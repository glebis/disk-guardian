'use strict';

// Requiring this module throws if the compiled binary is absent. Callers treat
// that as "cleanup unavailable" and fail closed; there is no fallback deletion
// mechanism (destructive-readiness spec §9.4).
const addon = require('./build/Release/trash.node');

if (typeof addon.trashItem !== 'function') {
  throw new Error('@disk-guardian/trash: the native addon does not export trashItem');
}

module.exports = { trashItem: addon.trashItem };
