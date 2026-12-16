"""扫描命令

HOS-LS 的主要扫描入口命令。
"""

import click
from pathlib import Path

from src.core.config import ConfigManager
from src.cli.main import cli, console


@cli.command()
@click.argument("target", required=False, default=".", type=click.Path(exists=True))
@click.option("--output", "-o", help="输出文件路径")
@click.option("--ruleset", "-r", help="规则集")
@click.option("--diff", is_flag=True, help="扫描 Git 差异")
@click.option("--workers", "-w", type=int, default=4, help="工作线程数")
@click.option("--pure-ai", is_flag=True, help="启用纯AI深度语义解析模式")
@click.option("--ai-provider", help="AI 提供商")
@click.option("--ai-model", help="AI 模型")
@click.option("--incremental", is_flag=True, help="启用增量扫描")
@click.option("--langgraph", is_flag=True, help="使用 LangGraph 流程")
@click.option("--test", type=int, default=0, help="启用测试模式")
@click.option("--resume", is_flag=True, help="从断点恢复扫描")
@click.option("--truncate-output", is_flag=True, help="启用截断模式")
@click.option("--max-duration", type=int, default=0, help="最大扫描时长（秒）")
@click.option("--max-files", type=int, default=0, help="最大扫描文件数")
@click.option("--full-scan", is_flag=True, help="强制全量扫描")
@click.option("--index-status", is_flag=True, help="显示索引状态")
@click.option("--explain", is_flag=True, help="显示执行流程")
@click.option("--ask", help="轻量对话")
@click.option("--focus", help="聚焦分析指定文件或目录")
@click.option("--tool-chain", help="工具链，用逗号分隔")
@click.option(
    "--harness",
    is_flag=True,
    help="启用可选 Harness 模式（事件日志 + 运行工件；默认保持原扫描路径）",
)
@click.option(
    "--harness-dir",
    type=click.Path(file_okay=False),
    default=None,
    help="Harness 运行工件目录（默认 .hos-ls/harness）",
)
@click.option(
    "--harness-resume",
    default=None,
    metavar="RUN_ID",
    help="恢复指定 Harness 运行（需同时加 --harness；目标路径以记录为准）",
)
@click.option("--skip-data-update", is_flag=True, help="跳过数据更新检查")
@click.option("--sandbox", is_flag=True, help="启用沙盒动态验证")
@click.option("--priority-strategy", type=click.Choice(["full-scan", "api-first", "security-first", "performance-first", "balanced"]), default=None, help="扫描优先级策略")
@click.option("--static-only", is_flag=True, help="仅执行静态分析")
@click.option("--dynamic-only", is_flag=True, help="仅执行AI红队POC动态测试")
@click.option("--generate-poc", is_flag=True, help="生成 POC 脚本")
@click.option("--run-poc", is_flag=True, help="执行 POC 验证")
@click.option("--poc-only", is_flag=True, help="仅生成 POC")
@click.option("--poc-type", type=click.Choice(["default", "exploit_template"]), default="default", help="POC生成类型")
@click.option("--scan-ports", is_flag=True, help="启用API端口配置扫描")
@click.option("--ports-only", is_flag=True, help="仅执行端口扫描")
@click.option("--port-whitelist", multiple=True, type=int, default=None, help="端口白名单")
@click.option("--port-custom", multiple=True, type=int, default=None, help="自定义额外端口")
@click.option("--priority-rules", type=click.Path(exists=True), help="自定义优先级规则文件路径")
@click.option("--all-findings", is_flag=True, default=False, hidden=True, help="输出所有发现结果")
@click.option("--remote", is_flag=True, help="启用远程扫描模式")
@click.option("--remote-type", type=click.Choice(["ssh", "serial", "bluetooth", "api"]), default="ssh", help="远程连接类型")
@click.option("--remote-host", help="远程主机地址")
@click.option("--remote-port", type=int, help="远程端口")
@click.option("--remote-username", help="远程用户名(SSH)")
@click.option("--remote-password", help="远程密码(SSH)")
@click.option("--remote-key", help="SSH私钥路径")
@click.option("--remote-path", help="远程扫描路径")
@click.option("--serial-baudrate", type=int, default=115200, help="串口波特率")
@click.option("--serial-port", help="串口端口(如 COM1)")
@click.pass_context
def scan(ctx, target, output, ruleset, diff, workers, pure_ai,
         ai_provider, ai_model, incremental, langgraph, test, resume,
         truncate_output, max_duration, max_files, full_scan, index_status,
         explain, ask, focus, tool_chain, harness, harness_dir,
         harness_resume, skip_data_update, sandbox, priority_strategy, static_only,
         dynamic_only, generate_poc, run_poc, poc_only, poc_type,
         scan_ports, ports_only, port_whitelist, port_custom,
         priority_rules, all_findings, remote, remote_type, remote_host,
         remote_port, remote_username, remote_password, remote_key,
         remote_path, serial_baudrate, serial_port):
    """执行安全扫描
    TARGET: 要扫描的目标文件或目录 (默认: 当前目录)
    """
    config = ConfigManager.load()
    _apply_scan_args(config, {
        'output': output, 'ruleset': ruleset, 'workers': workers,
        'pure_ai': pure_ai, 'tool_chain': tool_chain,
        'ai_provider': ai_provider, 'ai_model': ai_model,
        'test': test, 'resume': resume, 'incremental': incremental,
        'full_scan': full_scan, 'langgraph': langgraph,
        'truncate_output': truncate_output, 'all_findings': all_findings,
        'index_status': index_status, 'explain': explain, 'ask': ask,
        'focus': focus, 'skip_data_update': skip_data_update,
        'sandbox': sandbox, 'priority_strategy': priority_strategy,
        'max_duration': max_duration, 'max_files': max_files,
        'static_only': static_only, 'dynamic_only': dynamic_only,
        'generate_poc': generate_poc, 'run_poc': run_poc,
        'poc_only': poc_only, 'scan_ports': scan_ports,
        'ports_only': ports_only, 'priority_rules': priority_rules,
    })

    ctx.ensure_object(dict)
    ctx.obj['config'] = config

    if harness_resume and not harness:
        raise click.UsageError("--harness-resume requires --harness", ctx)

    # 完成的 Harness 运行可在不提供 API Key 时恢复/读取；未完成重试会在扫描阶段校验。
    if config.pure_ai and not harness_resume:
        try:
            from src.ai.pure_ai.configuration import (
                PureAIConfigurationError,
                require_pure_ai_api_key,
            )

            require_pure_ai_api_key(config)
        except PureAIConfigurationError as exc:
            raise click.UsageError(str(exc), ctx) from exc

    _run_scan(
        config, target, output, remote, remote_type,
        harness=harness, harness_dir=harness_dir,
        harness_resume=harness_resume,
    )


def _apply_scan_args(config, kwargs):
    """将命令行参数应用到配置对象

    只写入扫描器实际读取的字段；``scan.ai_enabled`` 之类不存在的字段
    一律不写，避免 pydantic 校验在扫描启动时崩溃。
    """
    if kwargs.get('pure_ai'):
        config.pure_ai = True
    if kwargs.get('ai_provider'):
        config.ai.provider = kwargs['ai_provider']
        module_config = config.ai.modules.get('pure_ai')
        if module_config is not None:
            module_config.provider = kwargs['ai_provider']
    if kwargs.get('ai_model'):
        config.ai.model = kwargs['ai_model']
        module_config = config.ai.modules.get('pure_ai')
        if module_config is not None:
            module_config.model = kwargs['ai_model']
    if kwargs.get('tool_chain'):
        config.tools.tool_chain = [item.strip() for item in kwargs['tool_chain'].split(',')]
    if kwargs.get('workers') is not None:
        config.scan.max_workers = kwargs['workers']
    if kwargs.get('max_duration') is not None:
        config.max_duration = kwargs['max_duration']
    if kwargs.get('max_files') is not None:
        config.max_files = kwargs['max_files']
    if kwargs.get('test'):
        config.test_mode = True
        config.test_file_count = kwargs['test']
    if kwargs.get('resume'):
        config.resume = True
    if kwargs.get('incremental'):
        config.scan.incremental = True
    if kwargs.get('truncate_output'):
        config.truncate_output = True
    if kwargs.get('index_status'):
        config.scan.index_status = True
    if kwargs.get('explain'):
        config.scan.explain = True
    if kwargs.get('ask'):
        config.scan.ask = kwargs['ask']
    if kwargs.get('focus'):
        config.scan.focus = kwargs['focus']
    if kwargs.get('skip_data_update'):
        config.scan.skip_data_update = True
    if kwargs.get('sandbox'):
        config.sandbox.enabled = True
    if kwargs.get('priority_strategy'):
        config.scan.priority_strategy = kwargs['priority_strategy']
    if kwargs.get('static_only'):
        config.scan.static_only = True
    if kwargs.get('dynamic_only'):
        config.scan.dynamic_only = True
    if kwargs.get('generate_poc'):
        config.scan.generate_poc = True
    if kwargs.get('run_poc'):
        config.scan.run_poc = True
    if kwargs.get('poc_only'):
        config.scan.poc_only = True
    if kwargs.get('scan_ports'):
        config.scan.scan_ports = True
    if kwargs.get('ports_only'):
        config.scan.ports_only = True
    if kwargs.get('priority_rules'):
        config.scan.priority_rules_path = kwargs['priority_rules']
    if kwargs.get('output'):
        config.report.output = kwargs['output']
    if kwargs.get('ruleset'):
        config.scan.ruleset = kwargs['ruleset']


def _run_scan(
    config, target, output, remote, remote_type, *,
    harness=False, harness_dir=None, harness_resume=None,
):
    """运行扫描"""
    from src.core.scanner import SecurityScanner
    from src.core.remote_scanner import create_scanner

    if remote:
        scanner = create_scanner(remote_type, config=config)
    else:
        scanner = SecurityScanner(config)

    if getattr(config.scan, "index_status", False):
        scanner._show_index_status(target)
        return

    if getattr(config.scan, "explain", False):
        scanner._show_execution_plan()
        return

    ask = getattr(config.scan, "ask", None)
    if ask:
        scanner._answer_question(ask)
        return

    if harness:
        from src.harness import DEFAULT_ARTIFACT_ROOT, HarnessRunner

        runner = HarnessRunner(harness_dir or DEFAULT_ARTIFACT_ROOT)
        if harness_resume:
            harness_run = runner.resume_scan(harness_resume, config, scanner=scanner)
        else:
            harness_run = runner.run_scan(target, config, scanner=scanner)
        result = harness_run.result
        if not config.quiet:
            action = "恢复" if harness_run.resumed else "运行"
            console.print(
                f"[cyan][HARNESS] {action} {harness_run.run_id} 工件: {harness_run.artifact_dir}[/cyan]"
            )
    else:
        result = scanner.scan_sync(target)

    if output:
        from src.reporting.generator import ReportGenerator

        fmt = Path(output).suffix.lstrip(".").lower()
        if fmt == "md":
            fmt = "markdown"
        if fmt not in ("json", "html", "markdown", "sarif"):
            fmt = config.report.format
        ReportGenerator(config).generate([result], output, format=fmt)

    if not config.quiet:
        console.print("\n[bold green]✓ 扫描完成[/bold green]")
        console.print(f"  发现 [bold red]{len(result.findings)}[/bold red] 个安全问题")
