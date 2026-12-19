#!/usr/bin/env node
'use strict';

// `sharkpipe` bin: forwards all arguments to the platform binary.

const { run } = require('./_resolve.js');

if (require.main === module) {
  run([]);
}

module.exports = { run: run };
