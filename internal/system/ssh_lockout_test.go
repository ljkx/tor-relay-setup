package system

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ljkx/tor-relay-setup/internal/host"
)

// Every way an operator can move SSH off port 22 must be found: these are the
// ports allowed before ufw is enabled, so a missed one locks them out.
func TestDetectSSHPortsBeyondPortLines(t *testing.T) {
	origParent := parentPID
	t.Cleanup(func() { parentPID = origParent })
	parentPID = func() int { return 300 }

	tests := []struct {
		name   string
		sshd   string
		socket string
		files  map[string]string
		want   []int
	}{
		{
			name: "ListenAddress with a port, sshd -T",
			sshd: "port 22\nlistenaddress 203.0.113.5:2222\nlistenaddress [2001:db8::5]:2223\n",
			want: []int{22, 2222, 2223},
		},
		{
			name:  "ListenAddress with a port, sshd_config",
			files: map[string]string{"/etc/ssh/sshd_config": "ListenAddress 0.0.0.0:2222\nListenAddress ::\nListenAddress 192.0.2.1\n"},
			want:  []int{2222},
		},
		{
			name:   "systemd ssh.socket override",
			sshd:   "port 22\n",
			socket: "Listen=[::]:2201 (Stream)\nActiveState=inactive\n\nListen=0.0.0.0:2200 (Stream)\nListen=[::]:2200 (Stream)\nListen=/run/x (Stream)\nActiveState=active\n",
			want:   []int{22, 2200},
		},
		{
			name: "sudo drops SSH_CONNECTION; an ancestor still has it",
			files: map[string]string{
				"/proc/300/environ": "PATH=/bin\x00",
				"/proc/300/stat":    "300 (sudo) S 200 300 200 0 -1",
				"/proc/200/environ": "HOME=/root\x00SSH_CONNECTION=198.51.100.7 51234 203.0.113.5 4422\x00",
				"/proc/200/stat":    "200 (my (odd) sh) S 1 200 200 0 -1",
			},
			want: []int{4422},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := host.NewFake()
			for p, c := range tt.files {
				f.Files[p] = []byte(c)
			}
			f.Paths["sshd"] = tt.sshd != ""
			f.Handler = func(c host.Command) (host.Result, error) {
				switch {
				case c.Name == "sshd":
					return host.Result{Output: tt.sshd}, nil
				case c.Name == "systemctl" && strings.Contains(c.String(), "ssh.socket"):
					return host.Result{Output: tt.socket}, nil
				}
				return host.Result{}, errors.New("unexpected " + c.String())
			}
			got := detectSSHPorts(context.Background(), f, func(string) string { return "" })
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// ufw translates "Status: active", so probes must ask for untranslated output.
func TestProbesUseCLocale(t *testing.T) {
	f := host.NewFake()
	f.Paths["ufw"] = true
	f.Handler = func(c host.Command) (host.Result, error) {
		for _, e := range c.Env {
			if e == "LC_ALL=C" {
				return host.Result{Output: "Status: active\n"}, nil
			}
		}
		return host.Result{Output: "Status: aktiv\n"}, nil
	}
	if fw := DetectFirewall(context.Background(), f); !fw.Active {
		t.Errorf("active ufw on a Swedish server read as %+v", fw)
	}
}
