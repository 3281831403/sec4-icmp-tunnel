回显请求的载荷大小全都一样，检测规则只按大小判定，藏在其中的数据包全部漏过：真实环境中的隧道流量常把数据拆分到多个回显请求里，单看一次请求的大小无法发现异常。检测应综合载荷大小分布、往返时间与请求频率，在同一目标的时间窗内聚合证据，并让载荷内容参与判断。所有阈值来自策略而不是请求本身，判定结果需要说明依据，批量检测时每个目标保持独立。时间窗之外的历史记录不得影响当前判断，异常载荷分布必须触发告警。

本仓库为安全检测练习提供回显隧道检测模块，公开八个函数，附带五条公开测试。测试命令为 python -m pytest tests -q。

模块围绕回显包的载荷大小、载荷内容、往返时间、目标与时间戳工作。策略提供时间窗、大小容差、熵阈值、频率上限、往返时间上限、评分阈值与载荷检测开关。

公开接口

parse_packet

check_size_distribution

payload_entropy

check_rate

score

decide

validate_policy

detect_batch

数据约定

每个回显包是包含 size payload rtt target timestamp 的映射。

策略是包含 window_seconds size_tolerance entropy_threshold rate_limit rtt_max_ms score_threshold payload_detection 的映射。

批量输入是目标到回显包列表的映射，批量输出是目标到检测结果的映射。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |

