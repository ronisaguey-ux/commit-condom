#!/usr/bin/env node
'use strict';
// Thin shim: the command lives in src/cc.ts and is compiled to dist/cc.js. This path is a
// stable contract for git hooks, the systemd unit and ~/.config/agent-hooks/bin/cc-gate.
require('../dist/cc.js');
