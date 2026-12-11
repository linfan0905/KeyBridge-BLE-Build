# KeyBridge Socket BLE Alpha 5.3

实验性低延迟版本。沿用加密配对和 VM TCP 协议，不使用共享目录。新 BLE 特征使用 writeWithoutResponse + CoreBluetooth 流控，旧中继回退到确认写入；数据帧采用认证的紧凑格式。键鼠顺序、会话序号、超时释放和紧急退出保留。鼠标最多 60 Hz，RTT 较高时降低频率。延迟与 iPad 全屏后台稳定性需真机验证。

升级前保留 Alpha 5.2 文件；先切回本地，停止旧 VM 代理和实体 Mac BLE 中继，保持原 KeyBridge 2.5 服务运行。iPad 使用 Filza 覆盖安装新 deb，不先卸载旧 App；授权文件路径和 App 标识未改变。实体 Mac 在新目录解压 KeyBridgeBLEMac.zip，移除隔离属性后运行 App 内的可执行文件。VM 在新目录启动 KeyBridgeSocketProxy（参数为 VM 默认网关），Hammerspoon 加载新目录的 KeyBridge_VM_Socket5.lua。正常情况下无需重新配对。不要清除授权文件或公开密钥。短按かな切换，Ctrl+Option+Esc 紧急恢复本地。Console 输出 RTT；RTT 不是按键单向延迟。旧版回退时停止新版并恢复原程序和 Lua。

VM 代理只监听 127.0.0.1:18767；iPad 端 18766 仅接受经过认证的连接。首次授权必须比较六位码。请勿转发端口或提交真实凭据。
