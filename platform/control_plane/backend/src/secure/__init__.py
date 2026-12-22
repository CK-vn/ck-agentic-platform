"""Secure integration foundation: contracts, registry and vendor read adapters.

Nothing here performs a write unless a caller invokes an explicit command
(`IntegrationRegistry.discover(apply=True)`, `.verify`, `.reconcile`). Reads never create,
repair or stub a resource, and an upstream failure is never reported as empty or zero.
"""
