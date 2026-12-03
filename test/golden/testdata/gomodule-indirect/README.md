# bom golden fixture with an indirect dependency

A Go module requiring a module that requires another one, which the
go.mod lists as `// indirect`. The tests scan it offline, reading the
go.mod files of its dependencies from the module cache in
`../gomodcache`, so the indirect module hangs off the module that
requires it rather than off the root.
