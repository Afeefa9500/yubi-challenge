# NOT BUILT/VERIFIED: the authoring sandbox had no Docker. Core is stdlib-only, so this is minimal.
FROM python:3.12-slim
WORKDIR /app
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY src ./src
COPY tests ./tests
COPY tools ./tools
CMD ["sh", "tools/run_all.sh"]
