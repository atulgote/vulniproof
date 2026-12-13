"""vulniproof's own curated list of popular Python and AI/ML package names (design §4 A1: no third-party list).

Used only to say "did you mean X?" for a name that is close to one of these and is not itself on the list.
The list also holds real packages whose names are close to a popular one (checked on PyPI before adding,
e.g. pyaml, httpx2, psycopg-binary), so they are never reported.
Names are PEP 503 normalised. Additions go through a normal PR; a name is never removed without a reason.
"""

from __future__ import annotations

POPULAR: frozenset[str] = frozenset(
    """
    pip setuptools wheel packaging six requests urllib3 certifi charset-normalizer idna chardet python-dateutil
    pytz tzdata tzlocal typing-extensions attrs pyyaml ruamel-yaml jinja2 markupsafe click colorama rich tqdm
    pydantic pydantic-core pydantic-settings annotated-types numpy pandas scipy matplotlib pillow cryptography
    cffi pycparser pyopenssl boto boto3 botocore s3transfer jmespath awscli aiohttp aiosignal frozenlist
    multidict yarl async-timeout aiofiles anyio sniffio httpx httpcore h11 h2 websockets websocket-client
    grpcio grpcio-tools protobuf googleapis-common-protos google-api-core google-auth google-cloud-storage
    google-api-python-client oauthlib requests-oauthlib pyjwt jsonschema referencing rpds-py fastjsonschema
    filelock platformdirs virtualenv distlib tomli tomlkit toml importlib-metadata zipp more-itertools
    decorator wrapt deprecated psutil pyparsing lxml beautifulsoup4 soupsieve html5lib cachetools pyasn1
    pyasn1-modules rsa werkzeug flask itsdangerous blinker django djangorestframework fastapi starlette
    uvicorn gunicorn sqlalchemy sqlmodel alembic greenlet psycopg2 psycopg2-binary psycopg asyncpg pymysql
    mysql-connector-python redis celery kombu billiard vine amqp pymongo elasticsearch openpyxl xlrd
    xlsxwriter docutils sphinx pygments babel markdown mistune pytest pluggy iniconfig pytest-cov coverage
    pytest-mock pytest-xdist pytest-asyncio tox nox black isort flake8 pycodestyle pyflakes mccabe pylint
    astroid mypy mypy-extensions ruff pre-commit nodeenv identify cfgv poetry poetry-core hatchling hatch
    flit-core pdm uv twine build pyproject-hooks setuptools-scm cython pybind11 nbformat nbconvert notebook
    jupyter jupyterlab ipython ipykernel jupyter-client jupyter-core traitlets tornado pyzmq ipywidgets
    prompt-toolkit wcwidth pexpect ptyprocess parso jedi asttokens executing stack-data pure-eval debugpy
    nest-asyncio paramiko bcrypt pynacl fabric invoke docker kubernetes ansible ansible-core azure-core
    azure-identity azure-storage-blob msal msrest openai anthropic cohere mistralai google-generativeai
    google-genai groq litellm instructor dspy crewai pyautogen semantic-kernel ollama llama-cpp-python
    tiktoken langchain langchain-core langchain-community langchain-openai langchain-anthropic
    langchain-text-splitters langgraph langsmith llama-index transformers tokenizers huggingface-hub
    safetensors datasets accelerate diffusers peft trl bitsandbytes sentence-transformers sentencepiece
    evaluate torch torchvision torchaudio torchtext torchx lightning pytorch-lightning torchmetrics
    tensorflow tensorflow-cpu keras tf-keras tensorboard jax jaxlib flax optax onnx onnxruntime
    onnxruntime-gpu scikit-learn scikit-image xgboost lightgbm catboost statsmodels sympy networkx numba
    llvmlite polars pyarrow fastparquet dask distributed ray modin opencv-python opencv-python-headless
    opencv-contrib-python imageio albumentations timm ultralytics spacy nltk gensim textblob regex rapidfuzz
    thefuzz faiss-cpu faiss-gpu chromadb pinecone weaviate-client qdrant-client pymilvus lancedb pgvector
    mlflow wandb optuna hyperopt dvc streamlit gradio dash plotly bokeh seaborn altair panel shap lime
    einops xformers vllm triton deepspeed gymnasium gym stable-baselines3 openai-whisper librosa soundfile
    pydub nvidia-ml-py pynvml cupy jsonpatch jsonpointer orjson ujson simplejson msgpack marshmallow loguru
    structlog python-dotenv tenacity backoff retrying httplib2 uritemplate sentry-sdk prometheus-client
    opentelemetry-api opentelemetry-sdk pyspark snowflake-connector-python sqlparse great-expectations
    pandera tabulate prettytable termcolor typer fire pyinstaller selenium playwright scrapy mock freezegun
    faker hypothesis responses vcrpy factory-boy unstructured pypdf pypdf2 pdfminer-six pymupdf python-docx
    python-pptx jsonlines arrow pendulum humanize colorlog pyodbc cx-oracle oracledb boto3-stubs
    types-requests types-pyyaml setuptools-rust maturin pyaml
    httpx2 httpcore2 psycopg-binary uri-template tensorboardx
    """.split()  # noqa: SIM905 - a word list is easier to review than a quoted list
)
