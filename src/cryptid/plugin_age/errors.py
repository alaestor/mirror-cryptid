class Refused(Exception):
    """This plugin will not do what was asked, and has changed nothing."""


class Unobservable(Refused):
    """The token or PIV slot state could not be observed (absent token or transport)."""


class SlotError(Refused):
    """The PIV slot is occupied, but its age identity or certificate is unreadable."""


class NotReady(Refused):
    """A group member is declared but has never had a single generation -- not a
    configuration error, just a group still mid-buildout (a `DAG`, not a batch: members
    are meant to be minted one at a time, and the merge is meant to wait). A caller that
    only knows `Refused` still catches this the same way; `group_plan`/`group_apply`
    catch it by name to skip the merge instead of aborting the member being minted
    alongside it in the same cascaded `apply`.
    """
