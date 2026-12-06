"""Provisioning recipes without probing a card or resolving secret producers."""

from .. import generations, roles
from ..cards import decimal_serial
from ..home import payload_filename
from ..manual import Command, Step
from ..recipe import authentication, destination, emitted, home_of, prepare
from . import provision, scope
from .constants import MATERIALIZATION_HEADER, OPENPGP, PIV
from .errors import Refused


def recipe(request: dict) -> dict:
    target = request["target"]
    attrs, home = target["attributes"], home_of(request)
    if target["kind"] == "materializations":
        output_name = payload_filename(attrs["output"])
        out = destination(request, "secret")
        sources = []
        for applet in sorted(attrs["members"]):
            scope.check_applet(applet)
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
            "import os,pathlib,re,sys\n"
            f"unsafe=re.compile(r'[{roles.UNSAFE_CHARACTERS}]')\n"
            "values={}\n"
            "for applet,source in zip(sys.argv[2::2],sys.argv[3::2]):\n"
            " for line in pathlib.Path(source).read_bytes().decode('utf-8').split('\\n'):\n"
            "  if unsafe.search(line): raise ValueError('control character in role data')\n"
            "  if not line.strip() or line.lstrip().startswith('#'): continue\n"
            "  role,sep,value=line.partition('=')\n"
            "  role=role.strip()\n"
            "  if not sep or not role: raise ValueError('malformed role data')\n"
            "  values[applet.upper()+'_'+role.upper().replace('-','_')]=value\n"
            f"text={MATERIALIZATION_HEADER!r}+'\\n'\n"
            "text+=''.join(key+'='+values[key]+'\\n' for key in sorted(values))\n"
            "fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)\n"
            "with os.fdopen(fd,'w',encoding='utf-8') as output: output.write(text)\n"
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
                            str(out / output_name),
                            *(word for pair in sources for word in pair),
                        )
                    ),
                ),
            ),
        )
    if target["kind"] != "deviceSecrets":
        raise Refused(f"'{target['kind']}' is not a target this plugin recipes")
    device, applet = attrs["device"], attrs["applet"]
    scope.check_applet(applet)
    serial = decimal_serial(attrs.get("serial")) or "SERIAL"
    identifier = serial if applet == PIV else "CARD-ID"
    roles_ = sorted(attrs.get("pins", {}))
    commands = []
    if applet == OPENPGP:
        commands.append(Command(("oct", "list"), f"match CARD-ID to serial {serial}"))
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
        retry_argv = (
            provision.retry_command(applet, serial, retries)
            if serial != "SERIAL"
            else [
                "ykman",
                "--device",
                "SERIAL",
                applet,
                "access",
                "set-retries",
                *(
                    str(retries[role])
                    for role in (
                        ("user", "reset", "admin")
                        if applet == OPENPGP
                        else ("pin", "puk")
                    )
                ),
                *(["--force"] if applet == OPENPGP else []),
            ]
        )
        retry_steps.append(
            Step(
                "Set retry limits only during initial provisioning",
                "Immediately after the separately approved reset, authenticate with factory defaults through native prompts. Set the declared retry limits before installing replacement secrets. PIV resets PIN and PUK to defaults. Ordinary rotations skip this step and preserve the recorded limits; policy changes refuse rather than resetting credentials.",
                (Command(tuple(retry_argv)),),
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
