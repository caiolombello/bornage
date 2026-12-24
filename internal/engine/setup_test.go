package engine

import "testing"

func TestSignInAndConfigFailures(t *testing.T) {
	for message, want := range map[string]string{
		"Error loading login session token: x. Please reauthenticate with 'aws login'.":         "session_expired",
		"Unable to parse config file: /home/x/.aws/config":                                      "aws_config_invalid",
		"The config profile (x) could not be found":                                             "profile_not_found",
		"Unable to locate credentials. You can configure credentials by running \"aws login\".": "credentials_missing",
	} {
		if got := classify(message); got != want {
			t.Errorf("%s: %s", message, got)
		}
	}
}
