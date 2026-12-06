class Refused(Exception):
    """This plugin refused the request or halted after an uncertain hardware step."""


class CardNotFound(Refused):
    """No attached card matched the declared serial."""


class AmbiguousCard(Refused):
    """More than one attached card reported the declared serial."""
