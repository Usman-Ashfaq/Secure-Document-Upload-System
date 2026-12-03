class ServiceError(Exception):
    """Business-rule / security failure that maps to an HTTP status.

    commit=True means "persist the audit record written before raising"
    (used for denials, which must be logged even though the operation fails).
    """

    def __init__(self, status: int, detail: str, commit: bool = False):
        super().__init__(detail)
        self.status = status
        self.detail = detail
        self.commit = commit
