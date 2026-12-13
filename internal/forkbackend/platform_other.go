//go:build !windows

package forkbackend

import "errors"

type unsupportedPolicy struct{}

func LocalPolicy() Policy { return unsupportedPolicy{} }
func (unsupportedPolicy) Read() (PolicyValue, error) {
	return PolicyValue{}, errors.New("Windows personalization policy is unavailable on this platform")
}
func (unsupportedPolicy) Write(PolicyValue) error {
	return errors.New("Windows personalization policy is unavailable on this platform")
}
func ProxyStatus() string { return "unavailable_on_this_platform" }
