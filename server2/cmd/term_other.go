//go:build !linux

package main

import "errors"

func termMakeRaw(fd uintptr) (func(), error) {
	return nil, errors.New("raw terminal mode not supported on this platform")
}
