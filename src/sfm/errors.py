class VaultError(Exception):
    """A rejected request. Internal details do not reach the terminal or log."""


class AuthenticationError(VaultError):
    pass


class CompletionError(VaultError):
    """Publication succeeded, but durability or cleanup could not be confirmed."""
