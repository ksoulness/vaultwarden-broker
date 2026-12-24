"""vaultwarden-broker - a zero-plaintext secret broker for AI agents.

The caller (a model, a CLI, an MCP client) only ever holds an *alias*. The
broker resolves that alias to a value inside its own process memory, injects
it straight into a child process environment, and scrubs every common
encoding variant of that value out of the child's stdout/stderr before
anything is returned.

There is no code path in this package that hands a plaintext secret back to
the caller.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
