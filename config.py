import os
from dotenv import load_dotenv

load_dotenv()

GOOGLE_API_KEY = os.getenv("GOOGLE_API_KEY", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))

MODEL_NAME = os.getenv("GEMINI_MODEL", "google_genai:gemini-3.1-pro-preview")

IGNORED_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    "dist", "build", ".next", ".nuxt", ".tox", ".mypy_cache",
    ".pytest_cache", "eggs", "*.egg-info", ".idea", ".vscode",
    "coverage", ".coverage", "htmlcov", ".terraform", ".clones",
}

IGNORED_EXTENSIONS = {
    ".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin",
    ".jpg", ".jpeg", ".png", ".gif", ".ico", ".svg", ".webp",
    ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz",
    ".lock", ".woff", ".woff2", ".ttf", ".eot",
}

SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs",
    ".rb", ".php", ".c", ".cpp", ".h", ".hpp", ".cs", ".swift",
    ".kt", ".scala", ".sh", ".bash", ".sql", ".html", ".css",
    ".yml", ".yaml", ".json", ".toml", ".xml", ".md", ".txt",
    ".dockerfile", ".tf", ".hcl", ".env", ".cfg", ".ini", ".conf",
    ".properties", ".gradle", ".cmake",
}

EXTENSIONLESS_FILES = {
    "Dockerfile", "Makefile", "Procfile", "Vagrantfile", "Gemfile",
    "Rakefile", "Brewfile", "Jenkinsfile", "Fastfile", "Podfile",
    ".env", ".env.example", ".env.local", ".env.production",
    ".env.development", ".env.test", ".gitignore", ".dockerignore",
    ".eslintrc", ".prettierrc", ".babelrc", ".editorconfig",
    "docker-compose.yml", "docker-compose.yaml",
}

DEPENDENCY_MANIFESTS = {
    "requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml",
    "setup.py", "setup.cfg", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "Gemfile", "Gemfile.lock",
    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "pom.xml",
    "build.gradle", "build.gradle.kts", "composer.json", "composer.lock",
}

SECRET_FILE_PATTERNS = {
    ".env", ".env.local", ".env.production", ".env.development",
    ".env.test", "credentials.json", "service-account.json",
}

MAX_FILE_SIZE_KB = 500

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CLONE_DIR = os.path.join(BASE_DIR, ".clones")
