//go:build !linux

package device

import (
	"github.com/TernuxPJ/OryvexWPlus/wireguard/conn"
	"github.com/TernuxPJ/OryvexWPlus/wireguard/rwcancel"
)

func (device *Device) startRouteListener(bind conn.Bind) (*rwcancel.RWCancel, error) {
	return nil, nil
}
