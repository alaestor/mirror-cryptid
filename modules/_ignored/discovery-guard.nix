# Nucleus discovery skips any path segment prefixed `_`. If that ever stops holding, this
# module is imported and evaluation fails here rather than somewhere confusing.
throw "nucleus discovery imported a _-prefixed path"
