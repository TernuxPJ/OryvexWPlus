package main

import (
	"github.com/TernuxPJ/OryvexWPlus/proxy/pkg/mixed"
)

func main() {
	proxy := mixed.NewProxy()
	_ = proxy.ListenAndServe()
}
