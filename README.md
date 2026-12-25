<img src="assets/logo.png" alt="Mkbox Logo" width="376" />

# Mkbox

[![CI checks](https://img.shields.io/github/actions/workflow/status/CHE3MZ/mkbox/ci.yml?style=for-the-badge&logo=github&logoColor=99A0A8&labelColor=373F46&label=CI&color=32CA55)](https://github.com/CHE3MZ/mkbox/actions/workflows/ci.yml)
[![Website](https://img.shields.io/website?url=https%3A%2F%2Fche3mz.github.io%2Fmkbox%2F&style=for-the-badge&logo=readthedocs&logoColor=99A0A8&labelColor=373F46&label=Website&color=32CA55)](https://che3mz.github.io/mkbox/)
[![Coverage Status](https://img.shields.io/coveralls/github/CHE3MZ/mkbox?style=for-the-badge&logo=coveralls&logoColor=99A0A8&labelColor=373F46&label=Coverage&color=32CA55)](https://coveralls.io/github/CHE3MZ/mkbox?branch=master)

Mkbox is a tool that lets you do sandboxing on all three major operating systems!

# Backends

## All of the supported sandboxing backends:

| Backend    | Windows | MacOS | Linux | Prerequisites  |
|------------|---------|-------|-------|----------------|
| bubblewrap | ✖       | ✖    | ✔    | Bwrap Installed |
| landlock   | ✖       | ✖    | ✔    | None            |
| seatbelt   | ✖       | ✔    | ✖    | None            |
| PSEC       | ✔       | ✖    | ✖    | PSEC available  |
| elevated   | ✔       | ✖    | ✖    | The setup flag  |
| restricted | ✔       | ✖    | ✖    | None            |

# License

this project is licensed under the [MIT License](LICENSE).
