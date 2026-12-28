package main

import "errors"

// The SQLite driver doesn't build for browsers, so the browser version reports
// chat databases as not checked instead of passing them as clean.
var errDatabase = errors.New("chat databases need the command line version")

var sqliteMagic = []byte("SQLite format 3\x00")

func isChatDB(string) bool { return true }

func scanChatDB(string, func(Finding)) error { return errDatabase }
