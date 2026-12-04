package validator

import "testing"

func TestValidateReadOnlyCommand_Allowed(t *testing.T) {
	allowed := []string{
		"uptime",
		"df -h",
		"free -m",
		"ps aux | grep nginx | head -n 20",
		"ss -tulnp 2>/dev/null",
		"tail -n 100 /var/log/nginx/error.log | grep -i error",
		"systemctl status nginx",
		"journalctl -u myapp --no-pager -n 50",
		"docker ps -a",
		"docker logs --tail 100 web-api 2>&1 | grep ERROR",
		"nginx -t",
		"ip addr show",
		"top -b -n 1 | head -n 20",
		"ping -c 3 127.0.0.1",
		"sysctl vm.swappiness",
		"cat /etc/os-release && uname -a",
	}
	for _, cmd := range allowed {
		if err := ValidateReadOnlyCommand(cmd); err != nil {
			t.Errorf("expected command %q to be allowed, got error: %v", cmd, err)
		}
	}
}

func TestValidateReadOnlyCommand_Blocked(t *testing.T) {
	blocked := []string{
		"rm -rf /tmp/test",
		"echo hack > /etc/hosts",
		"cat /etc/passwd >> /tmp/out",
		"systemctl restart nginx",
		"systemctl stop myapp",
		"sed -i 's/a/b/g' /etc/app.conf",
		"awk '{print > \"/tmp/pwn\"}' /etc/hosts",
		"find /var/log -name '*.log' -delete",
		"cat /etc/hosts | tee /tmp/copy",
		"echo $(rm -rf /tmp/x)",
		"echo `whoami`",
		"python3 -c 'import os; os.remove(\"/tmp/a\")'",
		"bash -c 'rm /tmp/a'",
		"docker exec -it app sh",
		"docker rm -f app",
		"docker network rm net1",
		"nginx -s reload",
		"ip addr add 1.2.3.4/24 dev eth0",
		"dmesg -C",
		"sysctl -w net.ipv4.ip_forward=1",
		"journalctl --vacuum-time=1d",
		"tail -f /var/log/syslog",
		"PATH=/tmp ls",
		"ps aux &",
		"for i in 1 2; do echo $i; done",
		"sort -o /tmp/out /etc/hosts",
		"cat $HOME/.bashrc",
		"/tmp/evil_bin",
	}
	for _, cmd := range blocked {
		if err := ValidateReadOnlyCommand(cmd); err == nil {
			t.Errorf("expected command %q to be BLOCKED, but it was allowed", cmd)
		}
	}
}
