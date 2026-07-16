
# Package

version       = "0.1.0"
author        = "bk20x"
description   = "A new awesome nimble package"
license       = "MIT"
srcDir        = "src"
bin           = @["procman"]


# Dependencies

requires "nim >= 2.0.0"
requires "psutil"

task lbuild, "Hack":
  exec "nimble build --legacy"

task lrun, "Hack":
  exec "nimble run --legacy"
