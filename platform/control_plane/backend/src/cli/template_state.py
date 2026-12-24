"""What a Terraform state of a trusted template may contain, and what a given state does contain.

`Template` reads a reviewed template directory: every resource, data source and module it declares,
and the one provider each of them uses. `Template.check` holds a state against that. A state is
input from whoever could write to its bucket: Terraform installs the providers it names and later
changes or deletes the objects its ids point at. So anything the template does not declare is a
`Mismatch`, and so is any syntax this file does not know. Nothing is run, downloaded or resolved.

An accepted state is still not a true one. A forged id under a declared address looks like a real
one, so `check` also returns every such id as a claim, for a person to compare with the account.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional, Tuple

REGISTRY = "registry.terraform.io"
BUILTIN = "terraform.io/builtin/terraform"
STATE_KEYS = {"version", "terraform_version", "serial", "lineage", "outputs", "resources", "check_results"}
RESOURCE_KEYS = {"module", "mode", "type", "name", "provider", "instances", "each"}
INSTANCE_KEYS = {"index_key", "status", "deposed", "schema_version", "attributes", "sensitive_attributes", "identity",
                 "identity_schema_version", "private", "dependencies", "create_before_destroy"}
#: What says which object an instance is. Never an attribute that can hold a secret value.
CLAIM_KEYS = ("id", "arn", "name", "bucket", "role", "policy_arn", "cluster", "user_pool_id", "vpc_id")
ACCOUNT = re.compile(r"\barn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:([0-9]{12}):")


class Mismatch(Exception):
    """The state holds something the template does not declare, or one of them cannot be read."""


def shown(value: Any) -> str:
    """Text from a state for a message: escaped and short."""
    text = json.dumps(value)
    return text if len(text) <= 160 else text[:157] + "..."


# --- the template ---------------------------------------------------------------------------------


class Block(NamedTuple):
    type: str
    labels: Tuple[str, ...]
    attributes: Dict[str, str]
    blocks: List["Block"]


TOKEN = re.compile(r"""(?P<space>[ \t\r]+|\#[^\n]*|//[^\n]*|/\*.*?\*/)|(?P<newline>\n)|(?P<heredoc><<-?(?P<tag>\w+)[^\n]*\n)
                       |(?P<quote>")|(?P<word>[A-Za-z_][\w-]*)|(?P<other>.)""", re.S | re.X)


def _string_end(text: str, at: int) -> int:
    """The index after the quoted string that starts at `at`, with nested ${...} and %{...}."""
    at += 1
    while at < len(text):
        if text[at] == "\\":
            at += 2
        elif text[at] == '"':
            return at + 1
        elif text[at:at + 3] in ("$${", "%%{"):
            at += 3
        elif text[at:at + 2] in ("${", "%{"):
            depth, at = 1, at + 2
            while depth:
                if at >= len(text):
                    raise Mismatch("a string in the template does not end")
                if text[at] == '"':
                    at = _string_end(text, at)
                    continue
                depth += {"{": 1, "}": -1}.get(text[at], 0)
                at += 1
        else:
            at += 1
    raise Mismatch("a string in the template does not end")


def _tokens(text: str) -> Iterator[Tuple[str, str]]:
    at = 0
    while at < len(text):
        match = TOKEN.match(text, at)
        kind, end = str(match.lastgroup), match.end()
        if match.group("heredoc"):
            close = re.compile(r"^[ \t]*%s[ \t]*$" % re.escape(match.group("tag")), re.M).search(text, end)
            if not close:
                raise Mismatch("a heredoc in the template does not end")
            kind, end = "string", close.end()
        elif kind == "quote":
            kind, end = "string", _string_end(text, at)
        if kind != "space":
            yield kind, text[at:end]
        at = end


def _body(tokens: List[Tuple[str, str]], at: int, nested: bool) -> Tuple[Dict[str, str], List[Block], int]:
    attributes: Dict[str, str] = {}
    blocks: List[Block] = []
    while at < len(tokens):
        kind, text = tokens[at]
        if kind == "newline":
            at += 1
        elif text == "}" and nested:
            return attributes, blocks, at + 1
        elif kind != "word":
            raise Mismatch(f"unknown syntax in the template at {shown(text)}")
        elif tokens[at + 1:at + 2] == [("other", "=")]:
            value, depth, at = [], 0, at + 2
            while at < len(tokens) and not (depth == 0 and (tokens[at][0] == "newline" or tokens[at][1] == "}")):
                if tokens[at][0] == "other":
                    depth += (tokens[at][1] in "([{") - (tokens[at][1] in ")]}")
                value.append(tokens[at][1])
                at += 1
            if text in attributes:
                raise Mismatch(f"{shown(text)} is set twice in the template")
            attributes[text] = " ".join(value)
        else:
            at, labels = at + 1, []
            while at < len(tokens) and tokens[at][0] in ("string", "word"):
                labels.append(tokens[at][1].strip('"'))
                at += 1
            if tokens[at:at + 1] != [("other", "{")]:
                raise Mismatch(f"unknown syntax in the template after {shown(text)}")
            inner, children, at = _body(tokens, at + 1, True)
            blocks.append(Block(text, tuple(labels), inner, children))
    if nested:
        raise Mismatch("a block in the template does not end")
    return attributes, blocks, at


def parse(text: str) -> List[Block]:
    """The blocks of one .tf file."""
    attributes, blocks, _ = _body(list(_tokens(text)), 0, False)
    if attributes:
        raise Mismatch("an attribute outside any block in the template")
    return blocks


class Declared(NamedTuple):
    provider: str
    index: Optional[type]       # int for count, str for for_each, None for neither


def _index(block: Block) -> Optional[type]:
    return int if "count" in block.attributes else str if "for_each" in block.attributes else None


class Template:
    def __init__(self, root: Path):
        self.root = Path(root).resolve()
        self.resources: Dict[Tuple[Tuple[str, ...], str, str, str], Declared] = {}
        self.modules: Dict[Tuple[str, ...], Optional[type]] = {}
        self._files: Dict[str, str] = {}
        self._read(self.root, ())
        if not self.resources:
            raise Mismatch("the template declares no resource")
        listing = "".join(f"{name}\0{digest}\n" for name, digest in sorted(self._files.items()))
        #: Of the .tf files that were read, so that a plan names the template it was checked against.
        self.digest = hashlib.sha256(listing.encode()).hexdigest()

    def _read(self, directory: Path, path: Tuple[str, ...]) -> None:
        if len(path) > 8:
            raise Mismatch("the template's modules are nested too deep")
        if not directory.is_dir() or not directory.is_relative_to(self.root):
            raise Mismatch(f"no template directory for module {shown('.'.join(path))}")
        blocks: List[Block] = []
        for file in sorted(directory.iterdir()):
            if file.name.endswith(".tf.json") or re.search(r"(^|_)override\.tf$", file.name):
                raise Mismatch(f"{file.name}: JSON and override files are not supported")
            if file.suffix == ".tf":
                data = file.read_bytes()
                self._files[str(file.relative_to(self.root))] = hashlib.sha256(data).hexdigest()
                blocks += parse(data.decode())
        sources = self._providers(blocks, path)
        for block in blocks:
            if block.type in ("resource", "data") and len(block.labels) == 2:
                mode = "managed" if block.type == "resource" else "data"
                self.resources[(path, mode, *block.labels)] = Declared(self._provider(block, sources), _index(block))
            elif block.type == "module" and len(block.labels) == 1:
                source = block.attributes.get("source", "").strip('"')
                if not source.startswith("./") or "providers" in block.attributes:
                    raise Mismatch(f"module {shown(block.labels[0])}: only modules inside the template, with the root's providers")
                self.modules[(*path, block.labels[0])] = _index(block)
                self._read((directory / source).resolve(), (*path, block.labels[0]))

    @staticmethod
    def _providers(blocks: List[Block], path: Tuple[str, ...]) -> Dict[str, str]:
        if path and any(b.type == "provider" for b in blocks):
            raise Mismatch(f"module {shown('.'.join(path))} configures a provider of its own")
        sources: Dict[str, str] = {}
        for terraform in (b for b in blocks if b.type == "terraform"):
            for required in (b for b in terraform.blocks if b.type == "required_providers"):
                for name, value in required.attributes.items():
                    source = re.search(r'\bsource\s*=\s*"([a-z0-9./-]+)"', value)
                    if not source:
                        raise Mismatch(f"provider {shown(name)} has no source in the template")
                    sources[name] = source.group(1) if source.group(1).count("/") == 2 else f"{REGISTRY}/{source.group(1)}"
        return sources

    @staticmethod
    def _provider(block: Block, sources: Dict[str, str]) -> str:
        """As a state spells it. Without a declared source Terraform takes hashicorp/<name>."""
        name, _, alias = block.attributes.get("provider", block.labels[0].partition("_")[0]).replace(" ", "").partition(".")
        source = BUILTIN if name == "terraform" else sources.get(name, f"{REGISTRY}/hashicorp/{name}")
        return f'provider["{source}"]' + (f".{alias}" if alias else "")

    def allowed(self) -> Dict[str, List[str]]:
        return {"providers": sorted({d.provider for d in self.resources.values()}),
                "resource_types": sorted({key[2] for key in self.resources if key[1] == "managed"}),
                "data_types": sorted({key[2] for key in self.resources if key[1] == "data"})}

    # --- the state ----------------------------------------------------------------------------

    def _module(self, address: Any) -> Tuple[str, ...]:
        if address is None:
            return ()
        rest, path = address if isinstance(address, str) else "", []
        while rest:
            step = re.match(r'module\.([A-Za-z_][\w-]*)(?:\[(?:([0-9]+)|"([^"\\]*)")\])?(?:\.(?=module\.)|$)', rest)
            if not step:
                break
            path.append(step.group(1))
            used = int if step.group(2) is not None else str if step.group(3) is not None else None
            if tuple(path) not in self.modules or self.modules[tuple(path)] is not used:
                break
            rest = rest[step.end():]
        if rest or not path:
            raise Mismatch(f"the template has no module {shown(address)}")
        return tuple(path)

    def check(self, state: Dict[str, Any], account: str = "") -> List[Dict[str, Any]]:
        """The claims of a state on real AWS objects, or `Mismatch`."""
        if state.get("version") != 4 or set(state) - STATE_KEYS:
            raise Mismatch("this is not a state in the format this tool knows")
        claims: List[Dict[str, Any]] = []
        seen = set()
        for resource in _dicts(state.get("resources", [])):
            unknown = set(resource) - RESOURCE_KEYS
            path = self._module(resource.get("module"))
            key = (path, resource.get("mode"), resource.get("type"), resource.get("name"))
            address = ".".join(str(p) for p in ([resource["module"]] if path else []) + (["data"] if key[1] == "data" else []) + [key[2], key[3]])
            declared = self.resources.get(key) if all(isinstance(k, str) for k in key[1:]) else None
            if not declared:
                raise Mismatch(f"the template does not declare {shown(address)}")
            if resource.get("provider") != declared.provider:
                raise Mismatch(f"{shown(address)} names the provider {shown(resource.get('provider'))}; the template uses {declared.provider}")
            if unknown:
                raise Mismatch(f"{shown(address)} has unknown fields {shown(sorted(unknown))}")
            for instance in _dicts(resource.get("instances", [])):
                index = instance.get("index_key")
                full = address + ("" if index is None else f"[{json.dumps(index)}]")
                if set(instance) - INSTANCE_KEYS or not isinstance(instance.get("attributes", {}), dict):
                    raise Mismatch(f"{shown(full)} has unknown fields {shown(sorted(set(instance) - INSTANCE_KEYS))}")
                if type(index) is not (declared.index or type(None)) or (declared.index is int and index < 0):
                    raise Mismatch(f"{shown(full)}: the template does not declare such an instance")
                if "deposed" in instance:
                    raise Mismatch(f"{shown(full)} holds a second, deposed object; it must be cleaned up by hand first")
                if full in seen:
                    raise Mismatch(f"{shown(full)} is there twice")
                seen.add(full)
                if key[1] == "managed" and str(key[2]).startswith("aws_"):
                    attributes = instance.get("attributes") or {}
                    claim = {k: attributes[k] for k in CLAIM_KEYS if isinstance(attributes.get(k), str) and attributes[k]}
                    foreign = {a for v in claim.values() for a in ACCOUNT.findall(v)} - {account}
                    if account and foreign:
                        raise Mismatch(f"{shown(full)} points at account {shown(sorted(foreign))}, not at {account}")
                    claims.append({"address": full, **claim, **({"tainted": True} if instance.get("status") else {})})
        return sorted(claims, key=lambda c: c["address"])


def _dicts(value: Any) -> List[Dict[str, Any]]:
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise Mismatch("this is not a state in the format this tool knows")
    return value


def contents(state: Dict[str, Any]) -> Dict[str, Any]:
    """What a state names, whether accepted or not. Names only."""
    resources = [r for r in state.get("resources") or [] if isinstance(r, dict)]
    count: Dict[str, int] = {}
    for r in resources:
        if r.get("mode") == "managed":
            count[str(r.get("type"))] = count.get(str(r.get("type")), 0) + len(r.get("instances") or [])
    return {"terraform_version": str(state.get("terraform_version", "")),
            "providers": sorted({str(r.get("provider")) for r in resources}),
            "modules": sorted({str(r["module"]) for r in resources if r.get("module")}),
            "resource_types": dict(sorted(count.items())),
            "data_types": sorted({str(r.get("type")) for r in resources if r.get("mode") == "data"})}
