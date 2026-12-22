// Package worker is how a worker is reached and reports back: the command and result envelope
// (HxCommand, HxResult), the Manifest a worker announces (commands, the playbook contract, and
// each app's contract under Extensions), and the Router that enrolls, connects and serves it.
// It holds no business words: each app's contract is its own module under hxdna/interfaces.
package worker
