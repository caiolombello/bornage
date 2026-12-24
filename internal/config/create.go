package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrProfiles = errors.New("name 1 to 16 AWS profiles, each with --profile, see: bornage config profiles")
	ErrNames    = errors.New("each target needs its own name of letters, digits, - and _, write: --profile NAME=PROFILE")
	ErrRegion   = errors.New("--region takes one Region such as us-east-1, together with --profile")
)

// Choices reads the profiles that the operator named, each as PROFILE or
// NAME=PROFILE. A profile name that cannot name a target is not changed into
// one. The operator picks the name.
func Choices(args []string) ([]Target, error) {
	if len(args) == 0 || len(args) > 16 {
		return nil, ErrProfiles
	}
	seen := map[string]bool{}
	var out []Target
	for _, arg := range args {
		name, profile, named := strings.Cut(arg, "=")
		if !named {
			profile = name
		}
		if !ValidProfile(profile) {
			return nil, ErrProfiles
		}
		if !namePattern.MatchString(name) || seen[name] {
			return nil, ErrNames
		}
		seen[name] = true
		out = append(out, Target{Name: name, Profile: profile})
	}
	return out, nil
}

func ValidProfile(name string) bool { return profilePattern.MatchString(name) }
func ValidRegion(name string) bool  { return regionPattern.MatchString(name) }

// Encode returns a config with these targets, or an error if it would not load.
func Encode(targets []Target) ([]byte, error) {
	data, err := json.MarshalIndent(Config{Version: 1, Targets: targets}, "", "  ")
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := Parse(data); err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Absent fails when something is at path already, even a broken link.
func Absent(path string) error {
	if path == "" {
		return ErrWrite
	}
	switch _, err := os.Lstat(path); {
	case err == nil:
		return ErrExists
	case errors.Is(err, os.ErrNotExist):
		return nil
	}
	return ErrWrite
}

// Init writes a starter file for the operator to edit. It never overwrites.
func Init(path string) error { return create(path, []byte(template)) }

// Create writes a config with these targets. It never overwrites.
func Create(path string, targets []Target) error {
	data, err := Encode(targets)
	if err != nil {
		return err
	}
	return create(path, data)
}

func create(path string, data []byte) error {
	if path == "" || os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return ErrWrite
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrExists
	}
	if err != nil {
		return ErrWrite
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err != nil || cerr != nil {
		_ = os.Remove(path) // half a config would block the next try
		return ErrWrite
	}
	return nil
}
