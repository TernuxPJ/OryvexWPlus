//go:build !windows

package main

import "errors"

func sysProxySupported() bool { return false }

func setSystemProxy(enable bool, bindAddr string) error {
	if !enable {
		return nil
	}
	return errors.New("system proxy auto-toggle is only supported on Windows")
}
