package device

// lx: sing-box-lx SPEC 207 — the obfuscation keys of a uapi config checked
// without a running device.

// setDefaultHeaders gives the message types the values of plain WireGuard.
func (device *Device) setDefaultHeaders() {
	var header UintRange
	header.FromUint32(MessageInitiationType, MessageInitiationType)
	device.headers.init.Store(header)
	header.FromUint32(MessageResponseType, MessageResponseType)
	device.headers.response.Store(header)
	header.FromUint32(MessageCookieReplyType, MessageCookieReplyType)
	device.headers.cookie.Store(header)
	header.FromUint32(MessageTransportType, MessageTransportType)
	device.headers.transport.Store(header)
}

// CheckObfuscation reports the error IpcSet would return for config, which may
// hold the AmneziaWG device keys only (jc … disable_cookies). It is IpcSet
// itself on a bare Device: no bind, no tun, no goroutines, nothing to close.
func CheckObfuscation(config string) error {
	device := &Device{log: &Logger{Verbosef: DiscardLogf, Errorf: DiscardLogf}}
	device.setDefaultHeaders()
	return device.IpcSet(config)
}
