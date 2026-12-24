"use strict";

const { FuzzedDataProvider } = require("@jazzer.js/core");
const { parseConfig } = require("./config_parser");

/**
 * @param {Buffer} data
 */
module.exports.fuzz = function (data) {
  if (!Buffer.isBuffer(data) || data.length === 0) {
    return;
  }
  const provider = new FuzzedDataProvider(data);
  const text = provider.consumeRemainingAsString();
  try {
    parseConfig(text);
  } catch (err) {
    if (err instanceof SyntaxError) {
      return;
    }
    throw err;
  }
};
