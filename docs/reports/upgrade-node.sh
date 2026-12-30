#!/bin/bash
# 把运维节点 192.168.187.3 上已部署的 OpsLens 升级到 ~/opslens-test/src 中的版本（契约 0.6.0）。
# 只替换程序并重启服务；不动配置、证书、令牌、密钥。可重复执行。
# 之后执行 setup-target.sh，把新的 sudoers 模板装到目标机。
set -euo pipefail
SRC="$HOME/opslens-test/src"
[ -d "$SRC" ] || { echo "找不到源码目录 $SRC"; exit 1; }
sudo -v
sudo rm -rf /opt/opslens/src && sudo cp -r "$SRC" /opt/opslens/src
# 版本号没变，必须强制重装，否则 pip 会跳过
sudo /opt/opslens/venv/bin/pip install -q --force-reinstall --no-deps /opt/opslens/src
sudo systemctl restart opslens
sleep 3
systemctl is-active opslens || { sudo journalctl -u opslens -n 20 --no-pager; exit 1; }
grep -c "passwd -S -a" /opt/opslens/src/deploy/sudoers.d/opslens-ro >/dev/null && echo "程序已升级，模板含 passwd -S -a"
echo "完成。下一步执行 setup-target.sh。"
