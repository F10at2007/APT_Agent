# APT 日志分析比赛智能体

本工程已在初始工程上接入 DuckDB 日志检索、行为检测、多源证据关联和模型工具调用。运行时只读取日志及无标签索引，`Label.json` 仅供容器外评分。以下保留官方数据与提交合同，并补充当前实现的验证方式。

当前 B 榜源码为 v10：新增独立事件语义发现与两轮逐记录审阅，解决“没有旧强根或完整图组合就整体拒绝”的覆盖限制；补齐 PowerShell 脚本块，按剩余时间调度调查。新通道仅在 `AGENT_TRACK=B` 启用，保留 A 榜回归路径。B 榜新包为 `dist/apt-agent_b-v10.tar`，已通过 127 项容器测试、三题离线回归与 19 个源码文件一致性校验，预算为 20 元。真实外部日志对比、失败试验、部分标注限制及费用均记录在 `docs/apt-b-v10-improvement-report.txt`。该版没有已验证的 B 榜新分数。

上一轮 v9 改动：在源内稳定 GUID、PID、映像、用户与会话一致且没有生命周期冲突时，以首条真实操作作为缺失创建事件的身份锚点；不伪造创建日志。增加高价值操作优先检索和经过五元组、账号、唯一登录校验的双向跨主机调查，继续展开远端操作。模型仍须逐操作确认后才能进入答案。

v9 已通过 116 项测试；27 个含正常背景、交叉链、缺失事件、跨传感器时钟偏差及身份冲突的合成场景，完整候选链覆盖从 v8 的 18/30 提升至 30/30，负例场景候选数保持为零。该指标仅是合成候选召回，不能当作最终检测准确率或 B 榜成绩。另已完成 OTRF APT29 Day 1 的 196,081 条真实采集日志对比。方法、限制、原始结果与复现命令见 `docs/apt-v9-refactor-report.txt`。

v9 已完成 Docker 构建、116 项断网容器测试、三题离线回归及提交归档校验。B 榜使用 `dist/apt-agent_b-v9.tar`（20 元预算），A 榜使用 `dist/apt-agent_a-v9.tar`（3 元预算）。两包均为 `linux/amd64`，入口与 18 个业务源码文件已核对；未上传平台。

这台机器的 Docker 位于用户目录 `C:\Users\lurui\AppData\Local\Programs\DockerDesktop\resources\bin\docker.exe`，使用 `desktop-linux` 上下文。构建脚本支持 `-DockerPath` / `-DockerContext`，并会在 PATH 未配置时查找用户目录安装。

v8 增加独立的攻击链候选通道：全量源内进程生命周期索引 → 创建镜像互证、文件版本写入/执行/加载、网络五元组与登录会话关系 → 有界候选子图 → 模型逐操作确认 → 证据准入。新链无需命中旧强规则。罕见程度用于排序，主机相同或时间相近不能直接合并进程；候选本身不会自动写入答案。

`submission_agent/provenance.py` 实现关系索引与候选子图，`investigation.py` 负责覆盖优先调度和共享预算。场景间分配预算后，每个调查任务再分配独立费用和时间份额；任务用不完的份额留给后续任务。B 默认总预算上限 20 元，A 为 3 元。缺少进程创建记录的日志仍是图通道的覆盖限制。验证方法与结果见 `docs/apt-v8-refactor-report.txt`。

## Windows 原生验证与镜像构建

在 PowerShell 中可直接运行下列脚本，无需 make、sh 或调用 WSL。按实际 Python 安装位置替换解释器路径；每次验证选择新的输出目录，避免混用历史结果。

```powershell
& 'D:\Codeproject\APT_Agent\.venv\Scripts\python.exe' 'D:\Codeproject\APT_Agent\scripts\evaluate_training.py' --offline --output 'D:\Codeproject\APT_Agent\.local-output\my-run-01'
```

脚本调用真实入口处理全部训练场景，退出后用官方评分器分别评分，并输出 `summary.json`、每场景评分和独立的 `answers/`。默认不加载任何 `.env`。省略 `--offline` 时必须在当前进程环境中配置三个 `OPENAI_*` 变量；不要将密钥写入脚本。

Windows 可安装 Docker Desktop 并启用 WSL 2 后端。Docker 就绪后执行：

```powershell
pwsh -File 'D:\Codeproject\APT_Agent\scripts\build_submission.ps1' -Track B -Tag b-v10 -DockerContext desktop-linux -Python 'D:\Codeproject\APT_Agent\.venv\Scripts\python.exe'
```

构建脚本依次构建 `linux/amd64` 镜像、在断网且数据只读的容器中验证全部训练场景，再导出 `dist/apt-agent_b-v10.tar` 并显示 SHA256。只有验证通过才导出镜像；这一步仍不能验证真实模型网关效果。原生 Python 评测不能替代容器验证，A 榜训练成绩也不能代表 B 榜成绩。归档已存在时请选择新标签。

仓库当前只维护这套比赛实现，入口为 `python -m submission_agent.runner`。单元测试在仓库根目录运行：

```powershell
& 'D:\Codeproject\APT_Agent\.venv\Scripts\python.exe' -m unittest discover -s 'D:\Codeproject\APT_Agent\tests' -q
```

`.env.example` 列出比赛运行变量，仅供配置参考；程序不会自动加载 `.env`。本地验证产物保存在被 Git 忽略的 `.local-output/`。

## 1 你需要提交什么

修改程序后构建 Docker 镜像，将镜像导出为 tar 文件并在平台题目页上传。平台会自动启动容器、注入答案目录和数据目录、运行镜像入口，并收取答案目录下的全部文件进行判分。

平台对每次提交只运行一次，失败不重跑（以平台实际配置为准）。提交前务必在本地完整跑通。

## 2 快速开始

前置条件：Docker；`make train-test` 还需要 `make`、`sh`、`python3`。Windows 建议在 WSL 或 Git Bash 中执行。

1. 解压 `参赛者初始Docker.zip`，进入 `参赛者初始Docker/` 目录。
2. 安装并启动 Docker Desktop（macOS / Windows）或 Docker Engine（Linux）。
3. 将 `train.zip` 解压到本工程的 `data/` 目录（压缩包内已含 `train/` 目录），形成 `data/train/<场景名>/{Label.json, Label_Index.json, data/}`。`train.zip` 包含 A 榜 3 个训练场景；B 榜 21 个盲测场景不随本包发布。

```bash
# Linux / macOS / Git Bash
unzip /path/to/train.zip -d data/

# Windows PowerShell
Expand-Archive -Path C:\path\to\train.zip -DestinationPath .\data
```

4. 在本目录执行：

```bash
docker info
make build
# 没有 make 时可直接构建：
# docker build -t contest-participant:local .
make train-test SCENARIO=A2
```

- `make build`：构建 `contest-participant:local` 镜像；
- `make train-test`：按平台运行契约启动镜像，生成预测并在容器外评分。

结果保存在：

```text
.local-output/train/<场景名>/predict.json
.local-output/train/<场景名>/evaluation.json
.local-output/train/done.txt
```

初始代码分数通常较低，低分不代表环境有问题；确认流程跑通后再改进分析逻辑。

## 3 工程结构

| 路径 | 用途 |
| --- | --- |
| `submission_agent/runner.py` | 入口、全量索引、候选调查与检查点；读取 `DATA_PATH`、遍历场景、写出 `predict.json` 和 `done.txt` |
| `requirements.txt` | Python 依赖，增加依赖时固定精确版本 |
| `Dockerfile` | 镜像构建文件；入口为 `python -m submission_agent.runner` |
| `data/train/` | 本地训练场景，解压 `train.zip` 后生成，不进入镜像和提交包 |
| `scoring/score_predictions_v2.py` | 本地评分脚本 |
| `docs/Label_Index_字段说明.md` | 索引结构和各文件类型读取规则 |
| `scripts/` | 本地训练与评分脚本 |
| `Makefile` | `build`、`train-test`、`clean` |

`data/` 已被 `.dockerignore` 排除，不会进入镜像或提交包。

## 4 运行契约

### 4.1 环境变量

平台启动容器时注入以下环境变量：

| 变量 | 说明 |
| --- | --- |
| `ANSWER_PATH` | 答案输出目录，程序可写入。 |
| `DATA_PATH` | 题目数据根目录，程序只读。 |
| `OPENAI_BASE_URL` | OpenAI 兼容模型服务地址。 |
| `OPENAI_API_KEY` | 本次任务专用密钥，任务结束后立即失效。 |
| `OPENAI_MODEL` | 本次任务可用的模型，值为 JSON 数组字符串，例如 `["deepseek-v4.1-flash","glm-5.3-flash","glm-5.3","hy4","hy4-flash"]`。 |

比赛运行容器只能访问内网，不能访问公网；模型网关地址由 `OPENAI_BASE_URL` 注入。所有依赖都要在 `docker build` 阶段安装好，运行阶段再执行 `pip install` 会失败。

### 4.2 数据目录

`DATA_PATH` 下每个场景一个子目录：

```text
$DATA_PATH/
├── <场景名>/
│   ├── Label_Index.json
│   └── data/
└── ...
```

遍历 `DATA_PATH` 下的全部场景，不要只处理第一个场景，不要写死场景名。`DATA_PATH` 只读，不得写入。

### 4.3 答案目录与完成信号

```text
$ANSWER_PATH/
├── <场景名>/predict.json
└── done.txt
```

- 每个场景一份 `predict.json`；
- 全部写完后，在 `ANSWER_PATH` 根目录创建空文件 `done.txt`；
- 平台收取 `ANSWER_PATH` 下的全部文件，不要放入与答案无关的文件；
- 入口由镜像的 `ENTRYPOINT` 指定，平台运行时不追加参数；程序必须全自动运行。

平台在 `done.txt` 被创建、程序正常退出或超时强制停止时结束并收取 `ANSWER_PATH` 下的全部文件。建议在全部答案写完后创建 `done.txt`。

### 4.4 运行身份

镜像以默认 root 用户运行，不要设置非 root `USER`。平台答案目录的归属和写入方式以平台实际配置为准；如答案目录写入失败，先检查镜像是否设置了非 root 用户。

### 4.5 运行时限

平台按整个题目（全部场景）计时，当前为 60 分钟（以平台实际配置为准）。计时从容器启动开始，到 `done.txt` 出现、程序正常退出或超时强制停止为止；不按单个场景分别计时。

超时后平台强制停止容器，并按 `ANSWER_PATH` 中已经写出的内容收取答案。模型调用计入该时限；使用推理模型时注意耗时，必要时采用并发、上下文压缩或降级策略。

## 5 数据格式

### 5.1 `Label_Index.json`

`Label_Index.json` 是一个 JSON 对象：键是提交答案时使用的 `physical_record_id`，值只包含 `filepath` 和 `linenumber`。

```json
{"pr-example": {"filepath": "data/DC-01.example.local/ecar.json", "linenumber": 1}}
```

`filepath` 以 `data/` 开头；`linenumber` 从 1 开始。读取规则：JSONL 取第 N 行，XML 取第 N 个 `<Event>`，`.bash_history` 取第 N 条，单行文本取第 N 行。完整规则见 `docs/Label_Index_字段说明.md` 和赛题说明 1.3 节。

### 5.2 训练标签 `Label.json`

训练场景的 `Label.json` 是标准答案，包含三个顶层字段：

| 字段 | 说明 |
| --- | --- |
| `ta_physical_ids` | 按 ATT&CK 战术编号组织的证据物理 ID |
| `physical_id_set` | 全部攻击物理记录 ID |
| `storyline_attack_steps` | 攻击步骤 S1…Sn，每步一组物理 ID，供评分器计算步骤覆盖 |

提交的 `predict.json` 只需要 `ta_physical_ids` 和 `physical_id_set`；`storyline_attack_steps` 不需要提交，也不能出现在 `predict.json` 中。

## 6 输出格式与评分

每份 `predict.json` 顶层只能包含两个字段：

```json
{
  "ta_physical_ids": {
    "TA0002": ["pr-...", "pr-...", "pr-..."],
    "TA0011": "pr-..."
  },
  "physical_id_set": ["pr-...", "pr-..."]
}
```

- `ta_physical_ids`：ATT&CK 战术阶段（TA）到战术证据 ID 的映射；键为大写 `TA` 加四位数字；值为单个证据 ID（按 1 个候选处理）或按优先级排列的非空数组。每个 TA 只判定前 3 个候选；第 4 位及以后不参与 TA 判分，但如果同时写入 `physical_id_set`，仍可参与物理记录 F1 和 StepScore 评分。
- `physical_id_set`：物理记录 ID 数组，列出判断为攻击记录的全部物理记录 ID，评分时去重。
- 两个字段独立判分，不会互相自动补充；同一 ID 如要同时参与 TA 判分和物理记录判分，需要在两个字段中分别填写；`physical_id_set` 中的重复 ID 会在评分时去重；未发现攻击时可提交空预测。

单个场景满分 100 分：

```text
场景得分 = 30 × F1_TA + 20 × F1_ID + 50 × StepScore
```

B 榜取全部 21 个场景得分的算术平均；未提交或结果文件无效的场景按 0 分计入分母。三项定义见赛题说明 1.4.2 节。

本地评分：

```bash
python3 scoring/score_predictions_v2.py \
  --gold data/train/<场景名>/Label.json \
  --prediction .local-output/train/<场景名>/predict.json
```

## 7 修改智能体

当前实现的入口为 `submission_agent/runner.py` 中的 `main` 和 `analyze`；检测、证据关联、模型调查分别位于 `detection.py` / `signals.py`、`corroboration.py` / `prediction.py`、`agent.py` / `gateway.py`。

`main` 启动时读取 `ANSWER_PATH` 和 `DATA_PATH`，由 `Gateway.from_env()` 读取三个模型环境变量；没有可用模型时运行离线检测。程序在模型调查前保存规则结果，并在调查完成后更新；单个模型调查失败不会清空已经保存的证据。日志解析位于 `records.py`。

增加 Python 依赖时：

1. 在 `requirements.txt` 中固定精确版本；
2. 修改 `Dockerfile` 安装依赖；
3. 重新执行 `make build`；
4. 运行至少一个 `make train-test`，并用其余训练场景检查格式适配。

不要把个人模型密钥、Token、`.env` 文件、私有数据或历史评测结果写入源码或镜像。

## 8 本地验证

以下命令都在本机运行 `contest-participant:local`：`make train-test` 会继续调用本地评分脚本，手动 `docker run` 只启动容器。

### 8.1 使用 Makefile

```bash
make build
make train-test SCENARIO=A2
```

可选训练场景：

- `A1`
- `A2`
- `A3`

### 8.2 手动运行（不使用 Makefile）

```bash
mkdir -p ./output ./data
# 将 train.zip 解压到 ./data/（压缩包内已含 train/ 目录）

docker run --rm \
  -e ANSWER_PATH=/output \
  -e DATA_PATH=/data \
  -e OPENAI_BASE_URL=<模型服务地址> \
  -e OPENAI_API_KEY=<密钥> \
  -e OPENAI_MODEL='["<模型名>"]' \
  -v "$(pwd)/output:/output" \
  -v "$(pwd)/data/train:/data:ro" \
  contest-participant:local

find ./output -maxdepth 2 -type f
```

验证通过标准：每个场景目录下存在 `predict.json`，`ANSWER_PATH` 根目录存在 `done.txt`，容器正常退出且无未捕获异常。

## 9 提交

平台当前仅接受 Docker 镜像导出的 tar 文件上传。2026-12-01 的赛事公告将 B 榜整个赛期提交机会调整为 23 次；2026-12-02 16:07:36 公告又为该赛道所有选手增加 3 次提交机会。实际可用次数以平台为准。开发完成后执行：

```bash
make build
docker save -o contest-participant_v1.tar contest-participant:local
```

命名要求：

| 项 | 要求 |
| --- | --- |
| 镜像名 | 仅小写字母、数字和 `-` `_` `.` |
| tag | 每次提交使用新版本号，例如 `v1`、`v2`；不要使用 `latest` |
| tar 文件名 | `{镜像名}_{tag}.tar`，仅允许字母、数字和 `.` `_` `-` |

在平台题目页的提交框上传 tar 文件。

## 10 模型调用

模型服务为 OpenAI 兼容接口。平台注入 `OPENAI_MODEL`，值为 JSON 数组字符串，例如 `["deepseek-v4.1-flash","glm-5.3-flash","glm-5.3","hy4","hy4-flash"]`。使用 `json.loads` 解析，不要用 `.split(",")`。2026-12-02 16:07:36 公告已移除 `deepseek-v4-pro`，DeepSeek 系列仅提供 `deepseek-v4.1-flash`。

```python
import json
import os

value = json.loads(os.environ.get("OPENAI_MODEL", "[]"))
models = value if isinstance(value, list) else [value]
```

模型名必须精确匹配，不支持通配或别名，名单外的模型会被拒绝。当前模型及思考控制支持值：

| 模型 | 是否可关闭思考 | `reasoning_effort` 支持值 |
| --- | --- | --- |
| `deepseek-v4.1-flash` | 可以，传 `none` | `none`、`low`、`medium`、`high`、`max` |
| `glm-5.3-flash` | 不可以，传 `none` 返回 400 | `low`、`medium`、`high`、`max` |
| `glm-5.3` | 不可以，传 `none` 返回 400 | `low`、`medium`、`high`、`max` |
| `hy4` | 可以，传 `none` | `none`、`low`、`medium`、`high`、`max` |
| `hy4-flash` | 不可以，传 `none` 返回 200，但仍会思考 | `none`、`low`、`medium`、`high`、`max` |

模型价格（元/百万 token）：

| 模型 | 输入单价 | 输出单价 |
| --- | ---: | ---: |
| `deepseek-v4.1-flash` | 2 | 8 |
| `glm-5.3-flash` | 0.8 | 2.8 |
| `glm-5.3` | 8 | 28 |
| `hy4` | 6 | 18 |
| `hy4-flash` | 0.5 | 2 |

费用按实际 token 用量计算：输入和输出 token 分别按对应单价（元/百万 token）计费，两部分相加。

按 2026-12-02 15:34:32 公告，每次容器运行的模型额度为 **A 榜 3 元、B 榜 20 元**，由全部场景共享。`AGENT_TRACK=A` / `B` 显式选择榜单，`AGENT_BUDGET_CNY` 可设置更低预算，超出所选榜单上限会被截断；未设置预算时使用该榜单额度。不要根据场景数推断榜单。

原生 Python 入口未设置 `AGENT_TRACK` 时默认 A。Docker 镜像默认内置 `AGENT_TRACK=B`，用于 B 榜提交；提交 A 榜时用 `docker build --build-arg AGENT_TRACK=A -t apt-agent:a .`，或通过 Windows 构建脚本的 `-Track A` 参数构建，B 榜用 `-Track B`（默认）。训练脚本 `evaluate_training.py` 和 `run_training.sh` 始终覆盖为 A，即使验证的镜像面向 B 榜。平台不会自动注入这个自定义变量，因此提交前必须选择正确镜像。保留现有 3300 秒内部时限，为平台 60 分钟总时限留出收尾时间。

思考强度统一通过请求体顶层的 `reasoning_effort` 控制；不要传 `thinking`，网关会忽略。请显式设置 `reasoning_effort`，不要依赖默认值。

请求体顶层字段示例：

```
{
  "model": "deepseek-v4.1-flash",
  "messages": [{"role": "user", "content": "..."}],
  "reasoning_effort": "low"
}
```

`model` 从上面的清单中选择；`reasoning_effort` 按对应模型的支持值填写。Python OpenAI SDK 可用 `extra_body={"reasoning_effort": "low"}` 发送该顶层字段；其他语言直接放在请求 JSON 顶层。

`extra_body` 会把 `reasoning_effort` 放到请求体顶层；如果 SDK 支持直接传 `reasoning_effort=`，也可以直接写。对 `glm-5.3-flash`、`glm-5.3` 传 `none` 会返回 400。不同模型支持值不同，建议按模型分别设置，不要统一传同一个值。

`OPENAI_API_KEY` 与你的程序在同一容器内，程序可以读取。密钥每次任务单独签发，有用量上限和有效期，任务一结束立即失效。不要写入代码、镜像、日志或代码仓库；平台会收取 `ANSWER_PATH` 下全部文件，写入答案目录会被带出。不要将密钥用于任务外的请求或发送给第三方。

平台对模型网关有并发和限流限制，具体数值以平台配置为准。模型调用计入 4.5 的整题时限；使用推理模型时注意耗时，必要时采用并发、上下文压缩或降级策略。

模型上游可能偶发 502、超时或限流等错误。这类错误属于外部模型服务波动，不是赛题判分或平台数据问题，不属于主办方责任范围。程序应捕获异常，采用重试/退避、降级或跳过策略，确保单个请求失败不影响其他场景，并最终写出 `predict.json` 和 `done.txt`。

## 11 常见问题

1. **`docker info` 无法连接**

   Docker Desktop 或 Docker Engine 未启动。启动后重试。

2. **修改代码后结果不变**

   旧镜像不会自动读取新源码。重新执行 `make build`。

3. **平台报 `zip error: Nothing to do!`**

   `ANSWER_PATH` 为空，平台没有文件可打包。不需要自行对答案做 zip 压缩；这是平台内部打包空目录时的报错。检查程序是否在写文件前崩溃、是否创建了 `done.txt`、是否按场景写入了 `predict.json`。

4. **只有一个场景有分数**

   答案没有按场景分目录。按 `$ANSWER_PATH/<场景名>/predict.json` 输出，每个场景一份。

5. **平台超时**

   平台按整题 60 分钟计时（以实际配置为准），到点强制停止并按已写出内容收取。如果答案写完后平台仍在等待，检查是否创建了 `$ANSWER_PATH/done.txt`。

6. **平台启动即失败**

   常见原因是镜像架构不匹配或入口命令错误。arm64 机器构建时加 `--platform linux/amd64`；在本机用 `docker run` 复现入口错误。

7. **本地分数很低**

   初始检测逻辑只做少量关键词匹配，低分属正常现象。确认流程跑通后再改进分析逻辑。

## 12 申诉

如对判分或成绩有异议，请在赛事 QQ 群联系主办方，按主办方流程申诉；不要在答案目录中写入申诉材料。

## 13 A 榜反馈后的改进

平台 v1 答案在本地官方评分器复算的三个场景成绩为 74.7879、99.6226、94.9774，均分 89.7960；这与未调用模型的离线基线 70.8720 是不同评测模式。

模型调用现在优先选择可关闭思考的 `deepseek-v4.1-flash`，保留可用模型降级。思考模型预留更多输出 token；遇到截断时增加输出上限后重试，费用预留也随之调整。日志增加 `truncated_responses`，不再把截断与其他失败混在一起观察。模型输出要求紧凑、逐操作的证据节点。

查询工具可解析已经观察到的日志 ID、主机和 `session:<id>`，并支持在已知主机范围内使用过滤条件；无法唯一确定锚点时返回明确错误。不会跨到未观察过的主机做无界检索。模型最多调查四个符合阈值的独立告警簇，每簇最多六轮，仍受榜单总费用与总时间限制。

关联逻辑补充：已确认代码加载实例的低数量启动模块观察、同一写入任务投放的资源被已确认受控进程读取、模型已确认的 Linux 交互行为对应的登录和祖先进程。均保留主机、来源、会话、时间与 PID 生命周期边界，不使用训练场景名、物理记录 ID、IP 或攻击样本文件名作为检测规则。

Enterprise 战术指南补充 `TA0112 Defense Impairment`（MITRE，2026 年新增）：https://attack.mitre.org/tactics/TA0112/ 。明确的审计日志清除、安全工具或防火墙损坏与普通的规避、配置发现分别解释。提交程序不读取训练标签；验证脚本在推理完成后读取标签评分。

Windows 原生 DuckDB 测试若无响应，可使用构建脚本中的 Linux 容器回归测试。构建脚本会先运行测试，再进行三场景断网验证，成功后才导出提交包。历史答案后处理回放仅验证确定性关联效果，不能代替新版本在平台上的模型运行成绩。

## 14 v4 回退修复（a-v5）

v4 平台答案用官方评分器复算，均分为 66.2594；75 条标准物理记录全部命中，但另外提交了 50 条误报，且部分 TA 正确证据被挤出前三。a-v5 将模型回答作为待核实候选，通过独立合并层后才允许补全其他来源的记录。

新增记录需要与已确认的源内进程实例及其祖先关联，检查主机、进程映像、会话和 PID 生命周期。另一个交互会话只有在受控端点附近、具有多个不同的稀有自定义程序、唯一登录与跨来源登录佐证时才能进入；同主机、同 PID、罕见命令或模型自报高置信均不足以单独准入。具有独立强证据的其他攻击簇仍有自己的规则根节点。这一策略偏重精确率，可能漏掉尚无独立关联证据的新攻击链。

模型 TA 标签逐条记录核验；已有规则 TA 证据保留优先位置，模型只补充空余候选。运行日志新增 `[merge]`，记录提议、准入、拒绝及新增物理记录数量。

`scripts/replay_saved_answers.py` 可将脱敏保存回答接入实际 `runner.analyze`、调查工具与合并流程，全程不访问在线模型；推理完成后才读取标签评分。v4 的 22 次保存回答完整重放得到 85、100、100 分，均分 95，50 条原误报全部剔除，75 条正确记录保留。此结果验证合并修复，不是新平台成绩，也不能保证重新采样的模型回答仍有相同召回率。

## 15 进程实例与 TA 复核（a-v6 候选）

a-v6 保留 a-v5 的物理证据准入，增加独立的 TA 复核。模型新增的已准入实例若存在具体动作，程序会采集同主机、来源、PID、映像和生命周期内的有限上下文；先提出持久化、规避、凭据访问或防御破坏的标签与原文引用，再检查解释是否得到观测支持。两次模型调用共用原有费用与时间预算。复核只能将标签关联到已有物理记录，不能增加物理记录；规则证据优先于模型候选。

这条复核路径允许旧关键词规则没有识别出的具体操作获得 TA 标签。证据必须来自同一进程实例，引用内容必须实际展示；程序名、重复启动、普通配置查询和工具可能具有的能力不足以代替实际动作。原文引用匹配与两次模型判断仍不等于语义绝对正确，因此保留严格边界和回归检查。

调查上下文补充进程 GUID、对象 ID 和父对象 ID；提示词要求分开不同启动实例，并允许同一实例在有不同动作证据时具有多个标签。此设计依据公开的设备入侵行为研究，但没有加入场景名、答案 ID 或攻击文件名匹配规则。背景资料：[Cisco Talos 2024 研究](https://blog.talosintelligence.com/arcanedoor-new-espionage-focused-campaign-found-targeting-perimeter-network-devices/)。

目前固定历史回答回放仍为 85、100、100。A1 的已见记录没有提供缺失四个 TA 所需的具体动作，本版没有按文件名或顺序强行补标，不能声称 A1 已提分。

本地配置 `API_KEY=${DEEPSEEK_API_KEY}` 需展开环境变量；最初预检脚本误发字面字符串导致 401，不能据此判断密钥无效。`scripts/local_model_config.py` 修复展开、引用检查和引用缺失时报错，修复后预检 HTTP 200。用户授权后，用同一 `deepseek-flash` 配置各做一次真实 A1 对比，a-v5 与 a-v6 均为 85 分、21 条正确记录、零误报；按最高未缓存单价估算合计 0.150928 元。结果位于 `.local-output/live-A1-comparison`，不是平台成绩。本版仍为候选，尚未证明能提高 A1 分数。

## 16 v5 平台遗漏修复（a-v7）

实际 `dist/v5-output` 答案复算为 79.4545、100、100，均分 93.1515。A1 模型最终未引用配置查询，导致该进程创建/退出两条记录均遗漏，攻击步骤只命中 5/6；三个场景均无物理记录误报，26 次请求也无失败或截断。这与此前固定其他回答重放得到的 95 分是不同运行结果。

a-v7 在已通过 v5 准入、具有跨来源登录佐证的攻击会话中增加有限补全：同一稀有自定义程序在同一源内父 shell 实例下，十分钟内结束并再次执行，命令参数保持一致；两次执行之间仅有一个直接子进程，且该进程是稀有、完整结束的只读配置查询时，补入查询及其可唯一确认的退出/来源镜像。不同主机、会话、用户、父进程实例、常见重复查询、多个中间命令、缺少退出边界或 shell 表达式均不能使用这条补全。它只补物理证据，不从顺序猜测 TA。

对本次 v5 的 26 次保存回答重放，A1 为 85 分、21 条正确记录、零误报、6/6 步骤，另外两题保持 100，均分 95。历史 v4 的 22 次保存回答回归也保持 85、100、100，原 50 条误报仍全部剔除。这些是保存回答重放结果，不是新的平台运行成绩；A1 剩余 TA 分类失分尚未解决。

本版默认关闭未证明提分的实验 TA 复核；只有显式设置 `AGENT_TACTIC_REVIEW=1` 才启用。a-v7 提交包仍是 A 榜配置，不能作为内置 B 榜预算的包使用。诊断工具 `scripts/analyze_platform_results.py` 只导出评分与白名单响应字段，不复制平台临时密钥。
