"""依赖分析数据模型

定义依赖分析使用的枚举、常量和数据类。
"""

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.utils.logger import get_logger

logger = get_logger(__name__)

class Ecosystem(Enum):
    """依赖生态系统"""

    MAVEN = "Maven"
    PYPI = "PyPI"
    NPM = "npm"
    GRADLE = "Maven"  # Gradle 使用 Maven 坐标
    UNKNOWN = "Unknown"


class DependencyType(Enum):
    """依赖类型"""

    DIRECT = "direct"  # 直接依赖
    TRANSITIVE = "transitive"  # 传递依赖
    DEV = "dev"  # 开发依赖
    OPTIONAL = "optional"  # 可选依赖


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = "critical"  # 严重风险
    HIGH = "high"  # 高风险
    MEDIUM = "medium"  # 中风险
    LOW = "low"  # 低风险
    INFO = "info"  # 信息


class WarningType(Enum):
    """供应链警告类型"""

    TYPOSQUATTING = "typosquatting"  # 名称抢注
    DEPENDENCY_CONFUSION = "dependency_confusion"  # 依赖混淆
    UNMAINTAINED = "unmaintained"  # 停止维护
    DEEP_TRANSITIVE = "deep_transitive"  # 深层传递依赖
    CONFLICTING_VERSIONS = "conflicting_versions"  # 版本冲突
    DEPRECATED = "deprecated"  # 已弃用


# 常见高价值包的名称，用于检测名称抢注（typosquatting）。
# 数据是人工维护的常见包批次；表不全只会漏报，不会把未收录的正常包名当成合法基线。
# 注意：已弃用/停止维护的包只放在 _DEPRECATED_PACKAGES，不放进此表。
_WELL_KNOWN_PACKAGES: Dict[str, List[str]] = {
    "PyPI": [
        # Web / HTTP
        "requests", "urllib3", "flask", "django", "fastapi", "starlette",
        "uvicorn", "gunicorn", "werkzeug", "jinja2", "markupsafe",
        "aiohttp", "httpx", "requests-oauthlib", "oauthlib", "authlib",
        "python-jose", "pyjwt", "passlib", "bcrypt", "cryptography",
        "pyopenssl", "certifi", "charset-normalizer", "idna", "paramiko",
        "fabric", "beautifulsoup4", "lxml", "html5lib", "selenium",
        "playwright", "scrapy",
        # Data / science / AI
        "numpy", "pandas", "scipy", "matplotlib", "seaborn", "plotly",
        "dash", "streamlit", "gradio", "scikit-learn", "scikit-image",
        "statsmodels", "networkx", "sympy", "openpyxl", "xlsxwriter",
        "pyarrow", "polars", "duckdb", "pillow", "imageio",
        "opencv-python", "torch", "torchvision", "tensorflow", "keras",
        "transformers", "datasets", "accelerate", "huggingface-hub",
        "tokenizers", "safetensors", "openai", "anthropic", "tiktoken",
        "langchain", "langchain-core", "langchain-community",
        "langchain-openai", "langgraph", "llama-index", "chromadb",
        "faiss-cpu", "dspy", "langsmith",
        # Storage / messaging / cloud
        "sqlalchemy", "alembic", "psycopg2-binary", "psycopg", "pymysql",
        "pymongo", "motor", "asyncpg", "aiosqlite", "peewee", "sqlmodel",
        "boto3", "botocore", "aiobotocore", "google-cloud-storage",
        "azure-storage-blob", "minio", "redis", "celery", "pika",
        "dramatiq", "rq", "kafka-python", "confluent-kafka", "docker",
        "kubernetes", "gitpython",
        # Tooling / testing / docs
        "setuptools", "pip", "wheel", "pytest", "pytest-asyncio",
        "pytest-cov", "pytest-mock", "pytest-xdist", "coverage",
        "hypothesis", "tox", "nox", "pre-commit", "virtualenv", "pipenv",
        "poetry", "build", "twine", "black", "flake8", "ruff", "mypy",
        "isort", "pylint", "bandit", "safety", "pip-audit", "responses",
        "requests-mock", "faker", "freezegun", "sphinx", "mkdocs",
        "mkdocs-material", "jupyter", "notebook", "ipython", "ipykernel",
        "nbconvert", "nbformat",
        # Utility / config
        "pydantic", "pydantic-settings", "python-dotenv", "click",
        "typer", "rich", "tqdm", "six", "pyyaml", "python-dateutil",
        "pytz", "tzdata", "attrs", "cattrs", "packaging",
        "typing-extensions", "importlib-metadata", "more-itertools",
        "toolz", "joblib", "colorama", "termcolor", "sqlparse",
        "websockets", "grpcio", "protobuf", "msgpack", "orjson", "ujson",
        "simplejson", "toml", "tomli", "tomlkit", "ruamel-yaml",
    ],
    "npm": [
        # UI / frameworks
        "react", "react-dom", "react-router", "react-router-dom",
        "react-redux", "@reduxjs/toolkit", "redux", "mobx", "zustand",
        "next", "nuxt", "vue", "vue-router", "angular", "jquery",
        "bootstrap", "tailwindcss", "postcss", "autoprefixer", "sass",
        "less", "styled-components", "@emotion/react", "framer-motion",
        "classnames", "core-js", "regenerator-runtime", "rxjs", "immer",
        # Server / API
        "express", "koa", "fastify", "body-parser", "cookie-parser",
        "cors", "helmet", "morgan", "jsonwebtoken", "passport", "bcrypt",
        "bcryptjs", "mongoose", "mongodb", "pg", "mysql2", "sqlite3",
        "prisma", "@prisma/client", "sequelize", "typeorm", "knex",
        "redis", "ioredis", "socket.io", "ws", "graphql", "apollo-server",
        "@apollo/client", "express-graphql", "ajv", "joi", "yup", "zod",
        "nanoid", "validator",
        # Build / tooling / testing
        "lodash", "lodash-es", "axios", "webpack", "webpack-cli",
        "vite", "esbuild", "typescript", "ts-node", "tsx", "tslib",
        "eslint", "prettier", "jest", "vitest", "mocha", "chai",
        "cypress", "@playwright/test", "puppeteer", "playwright",
        "storybook", "@storybook/react", "nodemon", "concurrently",
        "cross-env", "rimraf", "glob", "minimist", "yargs", "inquirer",
        "ora", "chokidar", "fs-extra",
        # Misc
        "chalk", "commander", "debug", "dotenv", "moment", "dayjs",
        "date-fns", "luxon", "uuid", "sharp", "canvas", "openai",
        "langchain", "@langchain/core", "@babel/core",
        "@babel/preset-env", "@babel/runtime",
    ],
    "Maven": [
        "org.springframework:spring-core", "org.springframework:spring-web",
        "org.springframework:spring-webmvc", "org.springframework:spring-context",
        "org.springframework.boot:spring-boot",
        "org.springframework.boot:spring-boot-starter-web",
        "org.springframework.boot:spring-boot-starter-security",
        "org.springframework.boot:spring-boot-starter-data-jpa",
        "org.springframework.boot:spring-boot-starter-test",
        "org.springframework.security:spring-security-core",
        "com.google.guava:guava", "org.slf4j:slf4j-api",
        "org.slf4j:slf4j-simple", "junit:junit",
        "org.junit.jupiter:junit-jupiter",
        "org.junit.jupiter:junit-jupiter-api",
        "org.apache.commons:commons-lang3",
        "org.apache.commons:commons-collections4",
        "commons-io:commons-io",
        "com.fasterxml.jackson.core:jackson-databind",
        "com.fasterxml.jackson.core:jackson-core",
        "com.fasterxml.jackson.core:jackson-annotations",
        "org.apache.logging.log4j:log4j-core",
        "org.mockito:mockito-core",
        "org.hibernate.orm:hibernate-core",
        "org.projectlombok:lombok",
        "org.apache.httpcomponents:httpclient",
        "com.google.code.gson:gson", "com.alibaba:fastjson",
        "com.alibaba.fastjson2:fastjson2", "org.yaml:snakeyaml",
        "org.jsoup:jsoup", "com.squareup.okhttp3:okhttp",
        "com.squareup.retrofit2:retrofit",
        "org.testcontainers:junit-jupiter", "com.h2database:h2",
        "org.postgresql:postgresql", "io.netty:netty-all",
        "io.projectreactor:reactor-core",
        "org.jetbrains.kotlin:kotlin-stdlib",
    ],
}

# 已知的停止维护/已弃用包（只做名称命中，不做 typosquat 相似度判断）
_DEPRECATED_PACKAGES: Dict[str, Set[str]] = {
    "PyPI": {
        "django-appconf", "django-contrib-comments", "easy-thumbnails",
        "flask-scripts", "nose", "optparse", "pbr", "distribute",
        "pycrypto", "sklearn", "mock", "imp", "enum34", "typing",
        "configparser", "argparse", "pathlib2", "subprocess32", "futures",
    },
    "npm": {
        "request", "left-pad", "coffee-script", "gulp-util",
        "babel-polyfill", "uuid-v4", "node-uuid", "tslint", "node-sass",
        "nomnom",
    },
    "Maven": {"org.hibernate:hibernate-core"},
}


# =============================================================================
# 数据类定义
# =============================================================================


@dataclass
class VersionRange:
    """版本范围约束

    表示依赖声明中的版本约束条件，例如 >=1.0,<2.0。
    """

    raw_spec: str  # 原始版本声明字符串，例如 ">=1.0,<2.0" 或 "^1.2.3"
    min_version: Optional[str] = None  # 最低版本（含）
    max_version: Optional[str] = None  # 最高版本（不含）
    min_inclusive: bool = True  # 最低版本是否包含边界
    max_inclusive: bool = False  # 最高版本是否包含边界
    exact_version: Optional[str] = None  # 精确版本号（若为精确锁定）

    def matches(self, version: str) -> bool:
        """检查给定版本是否满足此范围约束

        版本按 SemVer/PEP 440 风格排序：预发布（a/b/rc/dev）小于同核心版本的正式版，
        post 版本大于正式版。例如 ``1.0.0rc1`` 不满足 ``>=1.0.0``。
        """
        try:
            self._parse_version(version)
            if self.exact_version:
                return self._compare_versions(version, self.exact_version) == 0
            if self.min_version:
                cmp = self._compare_versions(version, self.min_version)
                if self.min_inclusive and cmp < 0:
                    return False
                if not self.min_inclusive and cmp <= 0:
                    return False
            if self.max_version:
                cmp = self._compare_versions(version, self.max_version)
                if self.max_inclusive and cmp > 0:
                    return False
                if not self.max_inclusive and cmp >= 0:
                    return False
            return True
        except ValueError:
            return False

    @staticmethod
    def _parse_version(version: str) -> Tuple[Tuple[int, ...], Tuple[int, int, int]]:
        """Parse ``1.2.3[-rc1|.post1|+build]`` into (core tuple, qualifier key)."""
        match = re.fullmatch(
            r"\s*[vV]?(?P<core>\d+(?:\.\d+)*)(?P<suffix>.*?)\s*", str(version)
        )
        if not match:
            raise ValueError(f"invalid version: {version!r}")
        core = tuple(int(part) for part in match.group("core").split("."))
        suffix = match.group("suffix").strip()
        if "+" in suffix:
            suffix = suffix.split("+", 1)[0]
        normalized = re.sub(r"[-_.\s]+", "", suffix.lower())
        if normalized in ("", "final", "release", "ga"):
            return core, (0, 0, 0)
        for pattern, rank in (
            (r"dev(?:elopment)?(\d*)", -4),
            (r"(?:alpha|a)(\d*)", -3),
            (r"(?:beta|b)(\d*)", -2),
            (r"(?:rc|c|pre|preview|snapshot)(\d*)", -1),
        ):
            stage = re.fullmatch(pattern, normalized)
            if stage:
                return core, (rank, int(stage.group(1) or 0), 0)
        post = re.fullmatch(r"(?:post|rev)(\d*)", normalized)
        if post:
            return core, (0, 0, int(post.group(1) or 0))
        raise ValueError(f"unrecognized version suffix: {version!r}")

    @staticmethod
    def _parse_version_tuple(version: str) -> Tuple[int, ...]:
        """Backward-compatible core numeric tuple parser."""
        return VersionRange._parse_version(version)[0]

    @staticmethod
    def _compare_tuples(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
        """比较两个版本元组，返回 -1/0/1"""
        max_len = max(len(a), len(b))
        a_padded = a + (0,) * (max_len - len(a))
        b_padded = b + (0,) * (max_len - len(b))
        if a_padded < b_padded:
            return -1
        if a_padded > b_padded:
            return 1
        return 0

    @staticmethod
    def _compare_versions(v1: str, v2: str) -> int:
        """比较两个版本号字符串（含预发布/后发布限定符）"""
        t1 = VersionRange._parse_version(v1)
        t2 = VersionRange._parse_version(v2)
        cmp = VersionRange._compare_tuples(t1[0], t2[0])
        if cmp:
            return cmp
        if t1[1] < t2[1]:
            return -1
        if t1[1] > t2[1]:
            return 1
        return 0


@dataclass
class DependencyInfo:
    """单个依赖项的完整信息

    记录从依赖清单中解析出的每个依赖的详细信息。
    """

    name: str  # 依赖包名称
    group_id: Optional[str] = None  # Maven 组ID（仅 Maven/Gradle）
    artifact_id: Optional[str] = None  # Maven 构件ID（仅 Maven/Gradle）
    version_range: Optional[VersionRange] = None  # 版本范围约束
    resolved_version: Optional[str] = None  # 实际解析到的版本号
    ecosystem: Ecosystem = Ecosystem.UNKNOWN  # 所属生态系统
    dependency_type: DependencyType = DependencyType.DIRECT  # 依赖类型
    source_file: str = ""  # 来源清单文件路径
    line_number: int = 0  # 在清单文件中的行号
    metadata: Dict[str, Any] = field(default_factory=dict)  # 额外元数据

    @property
    def qualified_name(self) -> str:
        """获取限定名称（Maven 格式为 group:artifact，其他为包名）"""
        if self.group_id and self.artifact_id:
            return f"{self.group_id}:{self.artifact_id}"
        return self.name

    @property
    def display_version(self) -> str:
        """获取用于展示的版本信息"""
        if self.resolved_version:
            return self.resolved_version
        if self.version_range:
            return self.version_range.raw_spec
        return "unspecified"


@dataclass
class VulnerabilityInfo:
    """依赖漏洞信息

    记录某个依赖项匹配到的已知漏洞详情。
    """

    cve_id: str  # CVE 编号，例如 CVE-2021-44228
    dependency_name: str  # 受影响的依赖名称
    affected_version_range: str  # 受影响的版本范围描述
    severity: str  # 严重等级：critical/high/medium/low
    cvss_score: float  # CVSS 评分（0.0 ~ 10.0）
    summary: str  # 漏洞简要描述
    fixed_version: Optional[str] = None  # 修复版本号（若有）
    references: List[str] = field(default_factory=list)  # 参考链接
    source: str = ""  # 数据来源（NVD/OSV/GHSA 等）

    @property
    def is_critical(self) -> bool:
        """是否为严重漏洞（CVSS >= 9.0）"""
        return self.cvss_score >= 9.0

    @property
    def is_high(self) -> bool:
        """是否为高危漏洞（CVSS >= 7.0）"""
        return self.cvss_score >= 7.0


@dataclass
class SupplyChainWarning:
    """供应链风险警告

    记录依赖链分析过程中发现的供应链安全风险。
    """

    warning_type: WarningType  # 警告类型
    risk_level: RiskLevel  # 风险等级
    dependency_name: str  # 涉及的依赖名称
    message: str  # 详细描述信息
    confidence: float = 1.0  # 置信度（0.0 ~ 1.0）
    metadata: Dict[str, Any] = field(default_factory=dict)  # 附加元数据


@dataclass
class DependencyReport:
    """依赖链分析报告

    汇总一次完整的依赖链分析结果，包括所有依赖项、
    漏洞匹配结果、供应链风险警告和综合评分。
    """

    project_path: str  # 被分析项目的根目录路径
    dependencies: List[DependencyInfo] = field(default_factory=list)  # 所有已发现的依赖列表
    vulnerable_deps: List[VulnerabilityInfo] = field(default_factory=list)  # 存在已知漏洞的依赖列表
    supply_chain_warnings: List[SupplyChainWarning] = field(
        default_factory=list
    )  # 供应链安全警告列表
    risk_score: float = 0.0  # 综合风险评分（0.0 ~ 100.0，越高风险越大）
    ecosystem: str = ""  # 项目主要生态系统标识
    manifest_files: List[str] = field(default_factory=list)  # 已解析的清单文件列表
    analysis_metadata: Dict[str, Any] = field(default_factory=dict)  # 分析过程元数据

    @property
    def total_dependencies(self) -> int:
        """依赖总数"""
        return len(self.dependencies)

    @property
    def direct_dependencies(self) -> int:
        """直接依赖数量"""
        return sum(
            1 for d in self.dependencies if d.dependency_type == DependencyType.DIRECT
        )

    @property
    def transitive_dependencies(self) -> int:
        """传递依赖数量"""
        return sum(
            1
            for d in self.dependencies
            if d.dependency_type == DependencyType.TRANSITIVE
        )

    @property
    def critical_vulnerabilities(self) -> int:
        """严重漏洞数量"""
        return sum(1 for v in self.vulnerable_deps if v.is_critical)

    @property
    def high_vulnerabilities(self) -> int:
        """高危漏洞数量"""
        return sum(1 for v in self.vulnerable_deps if v.is_high)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式，便于序列化输出"""
        return {
            "project_path": self.project_path,
            "ecosystem": self.ecosystem,
            "manifest_files": self.manifest_files,
            "total_dependencies": self.total_dependencies,
            "direct_dependencies": self.direct_dependencies,
            "transitive_dependencies": self.transitive_dependencies,
            "risk_score": self.risk_score,
            "critical_vulnerabilities": self.critical_vulnerabilities,
            "high_vulnerabilities": self.high_vulnerabilities,
            "dependencies": [
                {
                    "name": d.qualified_name,
                    "version": d.display_version,
                    "ecosystem": d.ecosystem.value,
                    "type": d.dependency_type.value,
                    "source_file": d.source_file,
                }
                for d in self.dependencies
            ],
            "vulnerable_deps": [
                {
                    "cve_id": v.cve_id,
                    "dependency": v.dependency_name,
                    "severity": v.severity,
                    "cvss_score": v.cvss_score,
                    "summary": v.summary,
                    "fixed_version": v.fixed_version,
                    "source": v.source,
                }
                for v in self.vulnerable_deps
            ],
            "supply_chain_warnings": [
                {
                    "type": w.warning_type.value,
                    "risk_level": w.risk_level.value,
                    "dependency": w.dependency_name,
                    "message": w.message,
                    "confidence": w.confidence,
                }
                for w in self.supply_chain_warnings
            ],
            "analysis_metadata": self.analysis_metadata,
        }
