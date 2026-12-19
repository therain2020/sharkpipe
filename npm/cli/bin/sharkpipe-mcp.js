#!/usr/bin/env node
'use strict';

// `sharkpipe-mcp` bin: equivalent to `sharkpipe mcp ...` (prepends the `mcp`
// subcommand), handy for MCP client configs that take a bare executable.

const { run } = require('./_resolve.js');

if (require.main === module) {
  run(['mcp']);
}

module.exports = { run: run };
