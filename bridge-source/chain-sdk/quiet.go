package main

// Avoid credential/payload logging and default SDK log files in arbitrary cwd.
type quietLogger struct{}

func (quietLogger) Debugf(string, ...interface{}) {}
func (quietLogger) Infof(string, ...interface{})  {}
func (quietLogger) Warnf(string, ...interface{})  {}
func (quietLogger) Errorf(string, ...interface{}) {}
func (quietLogger) Debug(...interface{})          {}
func (quietLogger) Info(...interface{})           {}
func (quietLogger) Warn(...interface{})           {}
func (quietLogger) Error(...interface{})          {}
