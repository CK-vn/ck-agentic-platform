"""
Variable substitution for generated project DOWNLOADS.

Text substitution puts a value into whatever language the file is written in, so it is
limited to values with no meaning in any of them. Deployments do not use it: their values
travel in `deploy.auto.tfvars.json` (see `S3DeliveryService.deliver_template`).
"""

import re
import json
from typing import Dict, Any
import logging

logger = logging.getLogger(__name__)

#: No quote, whitespace, `$`, backtick, backslash, bracket, `;`, `&`, `|`, `#` or leading dash:
#: nothing that ends a string, starts an expression or becomes an option in shell, Python,
#: HCL, YAML, JSON or TypeScript.
_SAFE_TEXT = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._:/@+=,-]*)?")


def _is_safe(value: Any) -> bool:
    if isinstance(value, dict):
        return all(_is_safe(k) and _is_safe(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return all(_is_safe(v) for v in value)
    if value is None or isinstance(value, (bool, int, float)):
        return True
    return _SAFE_TEXT.fullmatch(str(value)) is not None


class SubstitutionService:
    """Service for substituting variables in template files"""

    # Binary file extensions that should not be processed
    BINARY_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf",
        ".zip", ".tar", ".gz", ".bz2",
        ".exe", ".dll", ".so", ".dylib"
    }

    def __init__(self):
        """Initialize substitution service"""
        self.variable_pattern = re.compile(r'\$\{([A-Z_]+)\}')

    def substitute_variables(
        self,
        template_files: Dict[str, bytes],
        variables: Dict[str, Any]
    ) -> Dict[str, bytes]:
        """
        Substitute variables in template files

        Args:
            template_files: Dictionary of file paths to file contents (bytes)
            variables: Dictionary of variable names to values

        Returns:
            Dictionary of file paths to processed contents (bytes)

        Raises:
            ValueError: a file uses a variable whose value could change the meaning of the
                file. Names the variable, never the value.
        """
        logger.info(f"Substituting variables in {len(template_files)} files")
        logger.debug(f"Variables: {list(variables.keys())}")

        processed_files = {}

        for file_path, content in template_files.items():
            # Check if file should be processed
            if self._is_binary_file(file_path):
                # Binary file - don't process
                processed_files[file_path] = content
                continue

            try:
                # Decode to string
                text_content = content.decode('utf-8')

                unsafe = sorted(name for name in self.extract_variables(text_content)
                                if not _is_safe(variables.get(name)))
                if unsafe:
                    raise ValueError(
                        f"{', '.join(unsafe)}: only letters, digits and ._:/@+=,- can be written into a project file")

                # Substitute variables
                processed_content = self.substitute(text_content, variables)

                # Encode back to bytes
                processed_files[file_path] = processed_content.encode('utf-8')

            except UnicodeDecodeError:
                # File is not UTF-8 text - treat as binary
                logger.warning(f"Could not decode {file_path}, treating as binary")
                processed_files[file_path] = content

        logger.info(f"Processed {len(processed_files)} files")

        return processed_files

    def substitute(self, text: str, variables: Dict[str, Any]) -> str:
        """
        Substitute variables in one string of text content

        Args:
            text: Text content
            variables: Variables to substitute. Keys are UPPER_SNAKE placeholder
                names — the pattern is `${([A-Z_]+)}`, so a lower-case key can
                never match. A placeholder with no matching key is left verbatim
                rather than being blanked.

        Returns:
            Processed text

        Public because it is the counterpart of the already-public
        `extract_variables(text)`: both operate on a bare string, and the pair is
        what lets a caller check a template before rendering it.
        """
        def replacer(match):
            var_name = match.group(1)
            value = variables.get(var_name)

            if value is None:
                logger.warning(f"Variable not found: {var_name}")
                return match.group(0)  # Leave as-is

            # Convert value to string based on type
            if isinstance(value, dict):
                # JSON-encode dictionaries (for tags, etc.)
                return json.dumps(value)
            elif isinstance(value, (list, tuple)):
                return json.dumps(value)
            elif isinstance(value, bool):
                return str(value).lower()
            else:
                return str(value)

        return self.variable_pattern.sub(replacer, text)

    def _is_binary_file(self, file_path: str) -> bool:
        """
        Check if file should be treated as binary

        Args:
            file_path: Path to file

        Returns:
            True if binary, False otherwise
        """
        # Check extension
        ext = "." + file_path.split(".")[-1] if "." in file_path else ""
        return ext.lower() in self.BINARY_EXTENSIONS

    def extract_variables(self, text: str) -> set[str]:
        """
        Extract variable names from text

        Args:
            text: Text content

        Returns:
            Set of variable names found
        """
        matches = self.variable_pattern.findall(text)
        return set(matches)

    def validate_variables(
        self,
        template_files: Dict[str, bytes],
        variables: Dict[str, Any]
    ) -> Dict[str, list[str]]:
        """
        Validate that all required variables are provided

        Args:
            template_files: Template files
            variables: Provided variables

        Returns:
            Dictionary of file paths to missing variable names
        """
        missing_by_file = {}

        for file_path, content in template_files.items():
            if self._is_binary_file(file_path):
                continue

            try:
                text_content = content.decode('utf-8')
                required_vars = self.extract_variables(text_content)
                missing_vars = required_vars - set(variables.keys())

                if missing_vars:
                    missing_by_file[file_path] = list(missing_vars)

            except UnicodeDecodeError:
                continue

        return missing_by_file
