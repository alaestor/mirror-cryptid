name:
if builtins.match "[a-z0-9]+(-[a-z0-9]+)*" name != null then
  name
else
  throw "cryptid: invalid plugin name '${name}'; use lowercase letters and digits separated by single hyphens"
