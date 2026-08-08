'use strict';

// Not named `*.test.js` and not placed under a `test/` directory on purpose:
// the repository root runs a bare `node --test`, and this suite really does
// move files to Trash. It runs only through this package's own `npm test`.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { trashItem } = require('./index.js');

// The fixture lives under $HOME rather than os.tmpdir(): trashItemAtURL puts an
// item into the Trash of the volume it lives on, and the temporary directory is
// not guaranteed to share a volume with the home directory.
const fixtureDirectory = path.join(os.homedir(), `.dg-trash-addon-test-${process.pid}`);

test.before(() => {
  fs.mkdirSync(fixtureDirectory, { recursive: true, mode: 0o700 });
});

test.after(() => {
  fs.rmSync(fixtureDirectory, { recursive: true, force: true });
});

test('moves a file to Trash and reports where it landed', () => {
  const original = path.join(fixtureDirectory, 'fixture.txt');
  fs.writeFileSync(original, 'trash addon fixture\n', { mode: 0o600 });

  const { trashedPath } = trashItem(original);

  assert.equal(typeof trashedPath, 'string');
  assert.notEqual(trashedPath, '');
  assert.equal(fs.existsSync(original), false, 'the original path still exists');
  assert.equal(fs.existsSync(trashedPath), true, 'the reported trashed path does not exist');

  fs.rmSync(trashedPath, { recursive: true, force: true });
});

test('rejects a relative path without touching the filesystem', () => {
  assert.throws(() => trashItem('fixture.txt'), (error) => {
    assert.equal(error.code, 'invalid_path');
    return true;
  });
});

test('reports a missing file as a trash failure', () => {
  const missing = path.join(fixtureDirectory, 'absent.txt');
  assert.throws(() => trashItem(missing), (error) => {
    assert.equal(error.code, 'trash_failed');
    assert.equal(typeof error.message, 'string');
    assert.notEqual(error.message, '');
    return true;
  });
});
