#!/usr/bin/env node
'use strict';
// Thin shim: the proxy lives in src/cc-proxy.ts and is compiled to dist/cc-proxy.js. This
// path is what commit-condom.service execs, so it must never move.
require('../dist/cc-proxy.js');
