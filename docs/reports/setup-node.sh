#!/bin/bash
# OpsLens 运维节点正式部署（在 192.168.187.3 上，以有 sudo 权限的用户执行）。
# 做的事：建服务账户 opslens、安装到 /opt/opslens、生成只读账户用的 SSH 密钥、自签证书、
# 写 /etc/opslens/config.toml（目标机 192.168.187.4）、生成两个测试令牌、安装并启动 systemd 服务。
# 对应文档：docs/deploy-http.md 第一至六节。可重复执行。
set -euo pipefail
SRC="$HOME/opslens-test/src"
NODE_IP=192.168.187.3
TARGET_IP=192.168.187.4
PORT=18443
TOKENS="$HOME/opslens-tokens"          # 测试令牌放这里，仅当前用户可读

[ -d "$SRC" ] || { echo "找不到源码目录 $SRC"; exit 1; }
sudo -v

echo "== 1. 服务账户与目录"
id opslens >/dev/null 2>&1 || sudo useradd --system --home-dir /var/lib/opslens --shell /usr/sbin/nologin opslens
sudo install -d -m 0755 /opt/opslens
sudo install -d -m 0750 -o root -g opslens /etc/opslens /etc/opslens/tls
sudo install -d -m 0700 -o opslens -g opslens /var/lib/opslens /var/lib/opslens/keys

echo "== 2. 安装程序"
sudo rm -rf /opt/opslens/src && sudo cp -r "$SRC" /opt/opslens/src
[ -x /opt/opslens/venv/bin/python ] || sudo python3 -m venv /opt/opslens/venv
sudo /opt/opslens/venv/bin/pip install -q /opt/opslens/src
/opt/opslens/venv/bin/opslens --help >/dev/null && echo "已安装"

echo "== 3. 只读账户用的 SSH 密钥（私钥仅 opslens 账户可读）"
sudo test -f /var/lib/opslens/keys/opslens_ro_ed25519 || \
  sudo -u opslens ssh-keygen -q -t ed25519 -N '' -C opslens-ro -f /var/lib/opslens/keys/opslens_ro_ed25519

echo "== 4. 目标机指纹：沿用你已核对过的记录"
ssh-keygen -F "$TARGET_IP" -f "$HOME/.ssh/known_hosts" | grep -v '^#' | sudo tee /etc/opslens/known_hosts >/dev/null
sudo test -s /etc/opslens/known_hosts || { echo "你的 known_hosts 里没有 $TARGET_IP，请先手工 ssh 一次并核对指纹"; exit 1; }
sudo chown root:opslens /etc/opslens/known_hosts && sudo chmod 0640 /etc/opslens/known_hosts

echo "== 5. 自签证书（7 天，仅测试用）"
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 7 -keyout /etc/opslens/tls/server.key \
  -out /etc/opslens/tls/server.crt -subj "/CN=opslens-test" -addext "subjectAltName=IP:$NODE_IP" 2>/dev/null
sudo chown opslens:opslens /etc/opslens/tls/server.key && sudo chmod 0600 /etc/opslens/tls/server.key
sudo chmod 0644 /etc/opslens/tls/server.crt

echo "== 6. 测试令牌与配置"
umask 077; mkdir -p "$TOKENS"
for name in ops bot; do /opt/opslens/venv/bin/opslens token new > "$TOKENS/.new.$name"; done
sudo tee /etc/opslens/config.toml >/dev/null <<EOF
[opslens]
state_dir = "/var/lib/opslens"

[server]
listen = "$NODE_IP:$PORT"
tls_cert = "/etc/opslens/tls/server.crt"
tls_key = "/etc/opslens/tls/server.key"

[defaults]
user = "opslens-ro"
identity_file = "/var/lib/opslens/keys/opslens_ro_ed25519"
known_hosts = "/etc/opslens/known_hosts"
sudo = true
tool_groups = ["inventory", "resources", "processes", "services", "network", "files", "logs", "runtime", "cluster", "security"]
read_paths = ["/etc"]
log_paths = ["/var/log"]

[hosts.target-04]
address = "$TARGET_IP"
labels = { env = "test" }

[hosts.other-04]
address = "$TARGET_IP"
labels = { env = "prod" }

[principals.ops]
$(sed -n 2p "$TOKENS/.new.ops")
hosts = ["*"]

[principals.bot]
$(sed -n 2p "$TOKENS/.new.bot")
select = [{ env = "test" }]
tool_groups = ["inventory", "resources"]
min_sensitivity = "restricted"
EOF
sudo chown root:opslens /etc/opslens/config.toml && sudo chmod 0640 /etc/opslens/config.toml
for name in ops bot; do sed -n 1p "$TOKENS/.new.$name" > "$TOKENS/token.$name"; rm "$TOKENS/.new.$name"; done
sudo cat /etc/opslens/tls/server.crt > "$TOKENS/server.crt"      # /etc/opslens 只有 root 和 opslens 组可进入
sudo -u opslens /opt/opslens/venv/bin/opslens principal list --config /etc/opslens/config.toml

echo "== 7. systemd 服务"
sudo install -m 0644 /opt/opslens/src/deploy/systemd/opslens.service /etc/systemd/system/opslens.service
sudo systemctl daemon-reload
sudo systemctl enable opslens >/dev/null 2>&1
sudo systemctl restart opslens
sleep 3
systemctl is-active opslens || { echo "服务没有起来，最后的日志："; sudo journalctl -u opslens -n 20 --no-pager; exit 1; }
curl -sS --cacert "$TOKENS/server.crt" "https://$NODE_IP:$PORT/healthz"; echo
echo
echo "完成。下一步执行 setup-target.sh 配置目标机。"
