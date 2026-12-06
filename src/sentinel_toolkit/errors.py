"""Toolkit exception hierarchy."""


class ToolkitError(Exception):
    """Base exception for toolkit failures."""


class AuthorizationBlocked(ToolkitError):
    """Authorization could not be established."""
