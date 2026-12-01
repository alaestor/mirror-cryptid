"""Provisioning recipes without probing a card or resolving secret producers."""

from .. import generations, roles
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, home_of, prepare
from . import provision
from .constants import MATERIALIZATION_HEADER


def recipe(request: dict) -> dict:
    target = request["target"]
    attrs, home = target["attributes"], home_of(request)
    if target["kind"] == "materializations":
        out = destination(request, "secret")
        sources = []
        for applet in sorted(attrs["members"]):
            box = home.prospective("secret", "yubikey", f"{target['name']}/{applet}")
            current = generations.current(box) if home.vault_is_open else None
            sources += [
                (
                    applet,
                    str((current.path if current else box / "GENERATION") / roles.FILE),
                )
            ]
        # This is a standalone Python operation: it deliberately imports no project code.
        script = (
            "import pathlib,sys\nvalues={}\n"
            "for applet,source in zip(sys.argv[2::2],sys.argv[3::2]):\n"
            " for line in pathlib.Path(source).read_text().splitlines():\n"
            "  if not line.strip() or line.lstrip().startswith('#'): continue\n"
            "  role,sep,value=line.partition('=')\n"
            "  if not sep: raise ValueError('malformed role data')\n"
            "  values[applet.upper()+'_'+role.strip().upper().replace('-','_')]=value\n"
            f"text={MATERIALIZATION_HEADER!r}+'\\n'\n"
            "text+=''.join(key+'='+values[key]+'\\n' for key in sorted(values))\n"
            "with open(sys.argv[1],'x') as output: output.write(text)\n"
        )
        return emitted(
            prepare(out),
            Step(
                "Merge literal role data",
                "Read applet role files and prefix their keys with the applet name. The output is data, never shell code; do not source or eval it.",
                (
                    Command(
                        (
                            "python3",
                            "-c",
                            script,
                            str(out / attrs["output"]),
                            *(word for pair in sources for word in pair),
                        )
                    ),
                ),
            ),
        )
    device, applet = attrs["device"], attrs["applet"]
    identifier = str(attrs["serial"]) if applet == "piv" else "CARD-ID"
    roles_ = sorted(attrs.get("pins", {}))
    commands = []
    if applet == "openpgp":
        commands.append(
            Command(("oct", "list"), f"match CARD-ID to serial {attrs['serial']}")
        )
    for role in roles_:
        argv = provision.set_command(applet, role, identifier)
        commands.append(
            Command(
                tuple(
                    {"{old}": "/dev/fd/3", "{new}": "/dev/fd/4"}.get(word, word)
                    for word in argv
                ),
                f"rotate {role}",
            )
        )
    retry_steps = []
    retries = attrs.get("retries", {})
    provision.check_retries(applet, retries, attrs.get("pins", {}))
    if retries:
        retry_steps.append(
            Step(
                "Set retry limits only during initial provisioning",
                "Immediately after the separately approved reset, authenticate with factory defaults through native prompts. Set the declared retry limits before installing replacement secrets. PIV resets PIN and PUK to defaults. Ordinary rotations skip this step and preserve the recorded limits; policy changes refuse rather than resetting credentials.",
                (
                    Command(
                        tuple(
                            provision.retry_command(
                                applet, str(attrs["serial"]), retries
                            )
                        )
                    ),
                ),
            )
        )
    return emitted(
        authentication(request, device, applet),
        Step(
            "Optional first-time destructive reset, never a rotation step",
            "Run this only after separate consent to destroy this applet's keys and credentials. Do not use reset to resolve an uncertain PIN change. A normal rotation skips this step.",
            (Command(tuple(provision.reset_command(applet, identifier))),),
        ),
        *retry_steps,
        Step(
            "Rotate each role with confirmed current authentication",
            "For oct, fd 3 contains the current role value and fd 4 its confirmed replacement, supplied through private pipes recreated before each invocation. For ykman, omit secret flags and answer its prompts on the terminal. If using a pipe, confirm the replacement before sending it: ykman skips interactive confirmation on piped input. Save candidates before the first change; record each confirmed role before proceeding. After an uncertain result stop and inspect rather than spending retries. Store confirmed role=value lines literally in secrets.env inside the vault, never as shell assignments to execute.",
            tuple(commands),
        ),
    )
