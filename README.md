# 实训网关策略与通讯证据

校区网安值班员按明确的实训网段、服务地址、DNS 主机名、TLS 证书公钥指纹和课期准备放行策略。每台网关有独立的策略代际和收录序号。控制端分开显示已安排、已应用、已拒绝和已关闭的策略。上传顺序有缺口时可在网关侧保留待交接材料，直到收到对端签发的收录证明。

工具在隔离环境中处理本地通讯元数据和已核验的证据。网关端提供参考裁决，实际部署由可信采集或执行组件传递来源地址、目的地址、端口、主机名、TLS 验证结果和公钥指纹。参考裁决不打开网络连接，也不替代真实网关的报文过滤和 TLS 校验。示例使用文档地址和虚构域名。

## 安装与验证

使用 Python 3.11 或以上版本和 SQLite 3.37 或以上版本。程序使用标准库。从项目根目录运行。

```sh
python3 -m campusguard --help
python3 -B -m unittest discover -s tests -v
python3 -m compileall -q campusguard
PYTHONPATH=. python3 -B tests/acceptance.py
```

最后一条在临时目录通过真实的控制端、网关端和文件交接命令完成一次策略发布，收录网关证据并检查发现的偏差。

## 现场运行

数据文件和交换目录须由操作系统权限保护。用 `new-key` 为各个网关生成独立密钥，密钥由两端分别安全保管，交换目录只放普通报文文件。HMAC 用于鉴别报文内容和通讯方向，报文仍需要存放于受限目录。网关和控制端是该密钥的信任范围。目录复核记录包含操作人的说明，直接调用本地命令的权限由操作系统控制。

```sh
mkdir -p local/keys local/exchange
python3 -m campusguard control --db local/control.sqlite init
python3 -m campusguard gateway --db local/north.sqlite init
python3 -m campusguard new-key local/keys/north-edge.secret
python3 -m campusguard new-key local/keys/south-edge.secret
python3 -m campusguard control --db local/control.sqlite catalog-import --keys local/keys --input fixtures/training.json
python3 -m campusguard gateway --db local/north.sqlite enroll north-edge --key local/keys/north-edge.secret
```

1. `control draft` 接受 `release`、`note`、`targets`、`from`、`until` 和 `grants`。许可含 `segment`、`endpoint`、`from` 和 `until`。时间为 UTC Unix 秒，含起点，到终点即失效。策略最长七天，空许可清单表示默认全部拒绝。目录中端点的地址、端口和指纹列表是明确允许集合。
2. `preview` 返回与当前确认策略相比增加、减少和变更的许可，`probe` 可用 `at` 和 `flow` 的数组比对具体通讯。每个网关先用 `review` 取得待复核摘要，再用 `approve` 导入 `release`、`gateway`、`approval_digest`、`reviewer` 和 `rationale`。父策略或目录发生变化时重新检查，不沿用过期复核。下发前可收回复核。
3. `schedule` 为已复核策略安排下发。如果指定多个网关，同一次排程整体成功或回退。每台网关同一时刻允许一项未确认交付。用 `exchange send-plan` 导出，用 `exchange take-plan` 收取。新代际在网关应用时立即接替父策略，尚未到新策略起点时会拒绝通讯。签收失败或超期拒绝不改变已应用代际。
4. 在网关用 `sample` 批量裁决带 `source`、`address`、`port`、`host`、`transport`、`tls_verified` 和 `pin` 的本地通讯元数据。实际执行组件可用 `record` 提供 `flow` 和 `actual` 对象。策略拒绝未知网段、非 TLS 通讯、未核验握手和证书指纹不符的会话。用 `hold` 暂停本地放行，下一次成功应用新代际后恢复。
5. 用 `exchange send-reports`、`take-reports`、`take-confirmation` 交付报文。报文按连续序号正常收录，相同签名报文重送得到相同的收录凭证。控制端如已收录但尚未写出回执文件，只需重新交付原转包。每个文件名绑定网关和序号范围，已有不同内容不覆盖。也可用 `gateway outbox`、`control upload`、`gateway confirm` 直接交接 JSON。
6. 接管人员可查 `delivery-chain`、`fleet`、`coverage`、`arrivals` 和 `triage`。正处置中的异常会按优先级显示。查到异常后可登记复核及关闭，关闭记录不清除网关策略差异。覆盖统计来自已确认策略和时间窗，通讯证据是否完整应另查收录进度。

## 紧急收窄与正式解除

合作服务出现异常时，安全人员不必逐台重发整份课程策略，也不必让网关停止全部放行。`narrow-issue` 接受 `narrowing`、`note`、`targets`（受影响网关）和 `scopes`（已批准的实训网段与合作服务编号）。每个目标网关必须至少有一个本网段范围，范围解析为目录中当前的服务主机、地址、端口和证书指纹后冻结，并为每个网关生成独立摘要的签名收窄指令。

- 用 `exchange send-narrow` / `take-narrow`（或控制端 `narrow-packet`、网关 `narrow-apply`）下发。网关把收窄保存在与策略代际独立的 `restriction` 表中：即使范围内没有已许可会话也会保存；随后应用任何普通课程计划都不能盖掉收窄，先到收窄再到普通计划同样生效。收窄在重启、切换代际和关闭异常记录后持续有效，匹配范围的通讯以 `emergency_restriction` 拒绝，其他课程不受影响。
- `narrow-board` 把网关分列为仍暴露（`exposed_pending`，指令未确认）、已执行隔离（`isolated_enforced`）和解除流程中（`lift_in_progress`）。控制端只在收录网关签名 `narrow_ack` 后才把网关计入已隔离；指令发出但没有应答时仍显示为暴露，不能据此报告隔离完成。
- 解除在控制端办理并可追查：`narrow-lift` 登记复核人、理由并生成解除摘要，`lift-packet` 或 `exchange send-lift` 导出，网关 `lift-apply` 或 `exchange take-lift` 执行。一次解除只去掉明确确认的那次收窄；其他未解除的范围、以及课程策略本来不允许的通讯继续拒绝。网关对未保存的收窄拒绝解除，同编号不同内容按冲突处理。
- `narrow-show` 查看一次收窄的全部范围和每台网关状态；`narrow-review` 汇集该收窄的生效、解除确认与相关通讯裁决证据，便于复核并行下发、部分网关未确认、两次收窄重叠及解除期间的实际放行。`fleet` 同时显示每台网关生效中和待确认的收窄数量，`checkup` 状态证明会比对双方保存的收窄清单。

## 存档与状态核对

`control backup --output <存档路径>` 生成一致性副本，`control --db <存档路径> inspect-archive` 验证引用、策略摘要和收录边界，已有文件不会被覆盖。控制端可用 `checkup-request` 请求网关给出独立的短时状态证明，网关用 `checkup-reply` 回传，控制端通过 `checkup-verify` 比较网关实际已见代际、本地已确认上传和收录流水。状态证明只提供诊断，不补造正常策略签收或通讯证据。存档用于调查和比对。
