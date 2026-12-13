#!/usr/bin/env node
'use strict';
// Thin shim: the command lives in src/cc-wire-machine.ts and is compiled to
// dist/cc-wire-machine.js. Tests and docs call this path.
require('../dist/cc-wire-machine.js');
