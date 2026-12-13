//go:build windows

package main

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey            = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionSettingsChanged  = 39
	internetOptionRefresh          = 37
)

var (
	wininetDLL          = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptW = wininetDLL.NewProc("InternetSetOptionW")
)

func notifyWinInet() {
	_, _, _ = procInternetSetOptW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptW.Call(0, internetOptionRefresh, 0, 0)
}

func sysProxySupported() bool { return true }

func setSystemProxy(enable bool, bindAddr string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open registry key: %w", err)
	}
	defer k.Close()

	if enable {
		if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
			return err
		}
		if err := k.SetStringValue("ProxyServer", "socks="+bindAddr); err != nil {
			return err
		}
		_ = k.SetStringValue("ProxyOverride", "localhost;127.*;10.*;172.16.*;192.168.*;<local>")
	} else {
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
	}
	notifyWinInet()
	return nil
}
