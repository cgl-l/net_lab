# net_lab 的 GitHub 上手指南

这份指南写给第一次用 Git / GitHub 的你：**不用背命令，先看懂四个地方，再照着做几遍日常操作**。

> 仓库地址：https://github.com/cgl-l/net_lab （公开仓库）
>
> 本地目录：`D:\net_lab`　　Git 已经装好（`git --version` 能显示版本即可）。

---

## 1. 先建立一个心理模型：代码是怎么从电脑到 GitHub 的？

```text
你的工作区            暂存区              本地仓库                  GitHub（远程仓库）
D:\net_lab    ──add──▶  "这次要提交  ──commit──▶  .git 里的历史  ──push──▶  cgl-l/net_lab
(你编辑的文件)          哪些改动"                     (本机可离线用)             (别人也能看到)
```

- **工作区**：就是 `D:\net_lab` 文件夹。你平时用编辑器改的就是这里。
- **暂存区**：像购物车，`git add` 把“这次想提交的改动”放进去。
- **本地仓库**：`git commit` 后，改动变成一条带说明的快照，保存在隐藏的 `.git` 目录里。
- **远程仓库**：GitHub 上的那一份。`git push` 才真正把它送上去；只在本机 `commit` 不会自动出现在 GitHub。

一次提交（commit）包含：谁改的、什么时候、提交说明、这次改了哪些文件。有了它，改坏了可以回头看、甚至退回去。

---

## 2. 每天最常用的 5 个命令

先打开 PowerShell，进入项目目录：

```powershell
cd D:\net_lab
```

| 想做什么 | 命令 | 说明 |
| --- | --- | --- |
| 看现在有没有改动 | `git status` | 最常用！红色/未跟踪 = 还没加；绿色 = 已放进暂存区；没有输出或 `working tree clean` = 干净 |
| 看具体改了什么 | `git diff` | 显示还没 `add` 的逐行差异；内容较长时会分页显示，按 `q` 退出 |
| 把改动放进暂存区 | `git add .` | 把当前目录所有改动的**已跟踪文件**和新的未被忽略文件加入；只想加一个文件就写 `git add main.py` |
| 保存一个版本 | `git commit -m "说明这次改了什么"` | 说明要写具体一点，例如 `fix: 修正 gateway 超时显示`；只是改完提交，不上传 |
| 上传到 GitHub | `git push` | 第一次已用 `git push -u origin main` 关联好，之后直接 `git push` 即可 |

最顺手的日常流程就是：

```powershell
git status                # 1. 先看有什么改动
# ...用编辑器写代码、测试...
git diff                  # 2. 看一眼改了什么
git add .                 # 3. 放进暂存区
git commit -m "feat: 给 ping 增加新的参数"   # 4. 保存到本地历史
git push                  # 5. 上传到 GitHub
```

几个容易混淆的点：

- **`commit` 和 `push` 不是一回事**：`commit` 只是存到本机；忘了 `push` 的话 GitHub 上不会有新内容。
- 提交说明建议用“动词 + 做了什么”：`fix: 修复抓包提前结束时崩溃`、`docs: 补充 README 用法`、`feat: 新增 xxx 功能`。
- 没有改动时 `commit` 会提示 `nothing to commit, working tree clean`，这不是报错，说明东西都保存好了。
- 改完代码先自己跑一遍再提交，别把不能运行的版本当成品。测试命令见 [README](../README.md)。

### 看历史、退回改动

```powershell
git log --oneline --graph --decorate -10   # 最近 10 条提交，一行一条；按 q 退出
git show HEAD                              # 看最近一次提交具体改了什么
git restore main.py                        # 还没 add 时：丢弃 main.py 的修改
git restore --staged main.py               # 已 add：把文件从暂存区拿出来，文件内容不变
```

> `git restore 文件` 会**真的丢掉**你对这个文件的未提交修改，执行前想清楚。

---

## 3. 哪些东西不该上传？为什么有些文件“改了但 git status 看不到”？

打开项目根目录的 `.gitignore` 能看到忽略规则。本项目特意忽略了：

| 路径 | 原因 |
| --- | --- |
| `.venv/` | 虚拟环境体积大、换台电脑也不能直接通用，别人用 `pip install -r requirements.txt` 重建即可 |
| `__pycache__/` | Python 自动生成的缓存，没必要上传 |
| `logs/*`、`data/*`、`output/*` | 运行日志、抓到的 pcap、生成的报告；保留 `.gitkeep` 只是为了让空文件夹也被仓库收录 |
| `.env`、`*.json`、`*.csv` | 可能包含本机配置或敏感信息，默认不提交 |

所以你在 `data/` 抓了包、在 `output/` 生成了报告后，`git status` 不会显示它们——这是正常的。想确认某文件为什么被忽略：

```powershell
git check-ignore -v data/某个文件.pcap
```

> **公开仓库注意**：推上 GitHub 的内容所有人都能看到。不要把密码、token、私钥、别人的流量包、真实姓名/住址等信息提交进去；`.env` 被忽略也不代表绝对安全，敏感文件请直接放在项目外。

---

## 4. GitHub 网页上你能做什么？

打开 https://github.com/cgl-l/net_lab ：

- **Code 页**：直接浏览文件。`README.md` 会自动显示在首页，就是我们写的项目说明。
- **Commits（提交历史）**：每个文件右上角有 `History`，可以看某一行代码是哪次改的。
- **Issues**：本项目已开启，适合记“以后要做什么 / 发现的问题”，比如新建一个 issue 写“我想给 pcap 增加 IPv6 分片提示”，以后再慢慢实现。
- **Watch / Fork / Star**：看别人仓库时的关注/复刻/收藏按钮；自己的仓库用不到，但以后查资料会常用。
- **按钮 `Code` → `Download ZIP`**：不会用 Git 的人可以直接下载整个仓库的压缩包；你已经有本地仓库，不需要下载。
- **网页直接改文档**：打开 `README.md`，点右上角铅笔图标编辑，写清说明后点 `Commit changes`。这会在远程产生一条新提交，**回到电脑后先 `git pull` 再继续写代码**，否则之后推送会被拒绝。

仓库已配置的内容：

- 仓库名：`net_lab`（从 `cgl-l/First` 改名而来，旧地址访问会自动跳转到新地址）
- 简介与 Topics：说明这是一个用 Python / Scapy 学网络诊断与抓包解析的项目
- 默认分支：`main`；GitHub Pages、Actions 暂未启用，Wiki 已关闭（文档都在 `README.md` 和 `docs/` 里）

如果你想改简介或 Topics：在仓库页面右侧点齿轮图标（About）即可，普通浏览器操作即可，不需要命令行。

---

## 5. 本地改了东西，但 GitHub 上的 README 也被改过，怎么办？

推送时如果看到类似：

```text
! [rejected] main -> main (fetch first)
error: failed to push some refs ...
hint: Updates were rejected because the remote contains work that you do not have locally.
```

说明远程比你本地多了新的提交（例如你或别人在网页上改过文件）。**不要一上来就用 `git push --force`**，那样会覆盖远程的提交。正确做法：

```powershell
git pull --no-rebase     # 先把远程的新提交拉下来并尝试自动合并
git status               # 看是否有冲突
```

- 如果 Git 自动合并成功且没有冲突，再 `git push` 即可。
- 如果提示冲突（更少见，通常是同一个文件同一行两边都改了），打开被标记的文件，手动保留你要的内容，删掉 `<<<<<<<`、`=======`、`>>>>>>>` 这些冲突标记，保存后再：

```powershell
git add .
git commit -m "merge: 解决冲突"
git push
```

拿不准的时候，先把 `git status` 的输出留好，别执行 `git reset --hard` 或 `git push --force`。

### 换一台电脑 / 重新拉一份代码

这台电脑上 `D:\net_lab` 已经是克隆好的仓库，**不用再 clone 一次**。以后如果换电脑，或者想确认自己能从 GitHub 取回代码：

```powershell
git clone https://github.com/cgl-l/net_lab.git D:\net_lab_copy
cd D:\net_lab_copy
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\main.py -h        # 看到中文帮助说明就准备好了；抓包相关功能需要先安装 Npcap，详见 README
```

第一次 `git push` 时如果弹出浏览器让你登录 GitHub，按提示授权即可（Git Credential Manager 会记住登录，下次不用重复）。查看当前仓库关联的地址用 `git remote -v`。

---

## 6. 添加新文件 / 新文件夹的完整例子

假设你想加一个自己的学习笔记 `docs/我的笔记.md`：

```powershell
cd D:\net_lab
# 1. 用编辑器创建 docs\我的笔记.md 并保存
git status                  # 应能看到 Untracked files: docs/我的笔记.md
git add docs/我的笔记.md    # 或者 git add .
git commit -m "docs: 添加我的学习笔记"
git push
```

Git 不跟踪空文件夹；如果只想保留一个空目录结构，习惯上在里面放一个 `.gitkeep` 文件（如 `data/.gitkeep`）。

> 抓到的 pcap、生成的 `output/` 报告被 `.gitignore` 排除。如果将来确实要分享某个演示用的小 pcap，最好先确认它不含敏感信息，再用 `git add -f data/演示.pcap` 单独强制加入并提交。

---

## 7. 常见问题速查

| 现象 | 原因 / 处理 |
| --- | --- |
| `fatal: not a git repository` | 当前不在仓库目录里，先 `cd D:\net_lab` |
| `nothing to commit, working tree clean` | 没有新改动，不是错误 |
| 改了文件但 `git status` 不显示 | 文件被 `.gitignore` 忽略了，或改的是 `.venv` 等目录；用 `git check-ignore -v 文件` 查 |
| `git push` 提示 `Everything up-to-date` | 本地没有新的 commit，或提交只做在别的分支；用 `git log -3` 检查 |
| 推送被拒绝 `non-fast-forward` | 远程有本地没有的提交，先 `git pull --no-rebase`，合并后再 `push` |
| 第一次推 GitHub 时弹浏览器让你登录 | 正常：Git Credential Manager 帮你安全地登录，密码/token 不保存在项目文件里；**不要在聊天、代码或命令里明文粘贴 token** |
| 提示没有权限 403 / 登录成别的账号 | 登录的 GitHub 账号必须是有 `cgl-l/net_lab` 写权限的账号；检查 Windows 凭据管理器里的 GitHub 凭据或让 GCM 重新登录 |
| 想撤销最近一次**还没 push** 的 commit，但保留文件修改 | `git reset --soft HEAD~1`，改动会回到暂存区；不确定就别用 `--hard` |

---

## 8. 给初学者的节奏建议

1. 先只在本地 `add` / `commit`，熟悉 `git status` 和 `git log`。
2. 每完成一个小功能就提交并 `push` 一次，别攒到一大堆改动。
3. 每次开始写代码前先 `git status`，在网页改过东西就先 `git pull`。
4. 抓包和网络安全实验只在**自己的设备或明确获得授权的靶场**里做；本项目是学习工具，不用于探测或干扰他人的网络。
5. 注意：这个仓库目前**没有附带开源许可证文件（LICENSE）**。如果你打算让别人复用代码，可以以后在 GitHub 网页上 `Add file → Create new file`，文件名 `LICENSE`，按 GitHub 的模板选择许可证并提交；不打算授权就先保持默认（保留所有权利）。
