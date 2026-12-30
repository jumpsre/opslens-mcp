#!/bin/bash
# 在目标机 192.168.187.4 上创建只读账户并安装 sudoers 模板。
# 在 192.168.187.3 上执行（先跑完 setup-node.sh）：脚本把三个文件拷到目标机的 /tmp，
# 再经 ssh 以 sudo 执行，过程中会提示输入目标机上的 sudo 口令。
# 对应文档：docs/onboarding.md 第二、三节。可重复执行。
set -euo pipefail
NODE_IP=192.168.187.3
TARGET_IP=192.168.187.4
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

sudo cat /var/lib/opslens/keys/opslens_ro_ed25519.pub > "$WORK/opslens_ro.pub"
cp /opt/opslens/src/deploy/sudoers.d/opslens-ro "$WORK/opslens-ro.sudoers"
cat > "$WORK/opslens-target.sh" <<EOF
#!/bin/bash
set -euo pipefail
cd /tmp/opslens-setup
echo "== 只读账户"
id opslens-ro >/dev/null 2>&1 || useradd --create-home --shell /bin/bash opslens-ro
passwd --lock opslens-ro >/dev/null
usermod -aG systemd-journal,adm opslens-ro          # 只为读日志；不加入 sudo、docker 等组
install -d -m 0700 -o opslens-ro -g opslens-ro /home/opslens-ro/.ssh
# restrict：禁转发、禁终端；from：只允许运维节点使用这把密钥
echo "restrict,from=\"$NODE_IP\" \$(cat opslens_ro.pub)" > /home/opslens-ro/.ssh/authorized_keys
chown opslens-ro:opslens-ro /home/opslens-ro/.ssh/authorized_keys
chmod 0600 /home/opslens-ro/.ssh/authorized_keys
echo "== sudoers 模板（八条写死参数的只读命令）"
visudo -cf opslens-ro.sudoers
install -m 0440 -o root -g root opslens-ro.sudoers /etc/sudoers.d/opslens-ro
sudo -l -U opslens-ro
id opslens-ro
EOF

ssh "$TARGET_IP" 'rm -rf /tmp/opslens-setup && mkdir -m 700 /tmp/opslens-setup'
scp -q "$WORK"/opslens_ro.pub "$WORK"/opslens-ro.sudoers "$WORK"/opslens-target.sh "$TARGET_IP":/tmp/opslens-setup/
echo ">>> 接下来需要输入 $TARGET_IP 上的 sudo 口令"
ssh -t "$TARGET_IP" 'sudo bash /tmp/opslens-setup/opslens-target.sh; rm -rf /tmp/opslens-setup'

echo
echo "== 从运维节点做接入检查（以服务账户执行）"
sudo -u opslens /opt/opslens/venv/bin/opslens check-host target-04 --config /etc/opslens/config.toml || true
echo
echo "完成。把 check-host 的输出发给 Claude，或直接告诉它可以开始测试。"
