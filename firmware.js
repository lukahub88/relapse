(function () {
  "use strict";

  const SUPPORTED = [
    "14.22",
  ];

  const USER_AGENT_VERSION = /PlayStation 5\/(\d+\.\d+)/;
  const match = USER_AGENT_VERSION.exec(navigator.userAgent);
  const version = match ? match[1] : "";

  // main.js and the exploit read these directly.
  window.fw_str = version;
  window.fw_float = parseFloat(version);
  window.SUPPORTED_FIRMWARES = SUPPORTED.slice();

  window.firmware = {
    version,
    supported: SUPPORTED.slice(),
    isPlayStation: /PlayStation 5/.test(navigator.userAgent),

    /** Human-readable reason this console cannot be used, or null. */
    rejection() {
      if (!this.isPlayStation)
        return (
          "this page only runs on a PlayStation 5 (saw: " +
          navigator.userAgent +
          ")"
        );
      if (!version)
        return (
          "could not read a firmware version out of: " + navigator.userAgent
        );
      if (SUPPORTED.indexOf(version) < 0)
        return (
          "firmware " +
          version +
          " has no offsets. Copy offsets/TEMPLATE.js to" +
          " offsets/" +
          version +
          '.js, fill it in, and add "' +
          version +
          '" to' +
          " SUPPORTED in firmware.js. Present: " +
          SUPPORTED.join(", ")
        );
      return null;
    },
  };
})();
