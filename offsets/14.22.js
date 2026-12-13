// The supplied 14.22 offset database has no verified entries.
// Keep the runtime explicit about that state instead of using speculative values.
window.KRW = Object.freeze({
  firmware: "14.22",
  addressSemantics: "UNKNOWN",
  status: "NO_OFFSETS_VERIFIED",
  supported: false,
  entries: Object.freeze([]),
  policy:
    "Do not populate addresses without a source artifact, module identity, and RVA/VA/file-offset classification.",
});

if (typeof module !== "undefined" && module.exports) module.exports = window.KRW;
