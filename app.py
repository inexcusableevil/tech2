import re
from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from itsdangerous import BadSignature, Signer
from pydantic import BaseModel, ConfigDict, EmailStr, Field, ValidationError, field_validator


app = FastAPI(title="FastAPI KR2")

SECRET_KEY = "super-secret-key-for-kr2"
COOKIE_NAME = "session_token"
SESSION_MAX_AGE = 300
SESSION_REFRESH_AFTER = 180
LANGUAGE_RE = re.compile(r"^[a-zA-Z]{2,3}(?:-[a-zA-Z]{2,4})?(?:,[a-zA-Z]{2,3}(?:-[a-zA-Z]{2,4})?(?:;q=(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?))?)*$")

signer = Signer(SECRET_KEY)


class UserCreate(BaseModel):
    name: str = Field(..., min_length=1)
    email: EmailStr
    age: int | None = Field(default=None, gt=0)
    is_subscribed: bool | None = None


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1)
    password: str = Field(..., min_length=1)


class Product(BaseModel):
    product_id: int
    name: str
    category: str
    price: float


class CommonHeaders(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    user_agent: str = Field(..., alias="User-Agent", min_length=1)
    accept_language: str = Field(..., alias="Accept-Language", min_length=1)

    @field_validator("accept_language")
    @classmethod
    def validate_accept_language(cls, value: str) -> str:
        if not LANGUAGE_RE.fullmatch(value):
            raise ValueError("Invalid Accept-Language header format")
        return value


SAMPLE_PRODUCTS = [
    Product(product_id=123, name="Smartphone", category="Electronics", price=599.99),
    Product(product_id=456, name="Phone Case", category="Accessories", price=19.99),
    Product(product_id=789, name="Iphone", category="Electronics", price=1299.99),
    Product(product_id=101, name="Headphones", category="Accessories", price=99.99),
    Product(product_id=202, name="Smartwatch", category="Electronics", price=299.99),
]

USERS = {
    "user123": {
        "password": "password123",
        "name": "Demo User",
        "email": "user123@example.com",
        "role": "student",
    }
}


@app.exception_handler(HTTPException)
async def http_exception_handler(_: Request, exc: HTTPException) -> JSONResponse:
    if isinstance(exc.detail, dict):
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


def create_session_token(user_id: str, timestamp: int) -> str:
    payload = f"{user_id}.{timestamp}"
    return signer.sign(payload).decode()


def set_session_cookie(response: Response, user_id: str, timestamp: int) -> str:
    session_token = create_session_token(user_id, timestamp)
    response.set_cookie(
        key=COOKIE_NAME,
        value=session_token,
        httponly=True,
        secure=False,
        max_age=SESSION_MAX_AGE,
    )
    return session_token


def build_profile(username: str, user_id: str) -> dict:
    user = USERS[username]
    return {
        "user_id": user_id,
        "username": username,
        "name": user["name"],
        "email": user["email"],
        "role": user["role"],
    }


def get_current_timestamp() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def decode_session_token(token: str) -> tuple[str, int]:
    try:
        payload = signer.unsign(token).decode()
    except BadSignature as exc:
        raise HTTPException(status_code=401, detail={"message": "Invalid session"}) from exc

    try:
        user_id, timestamp_text = payload.rsplit(".", 1)
        UUID(user_id)
        timestamp = int(timestamp_text)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=401, detail={"message": "Invalid session"}) from exc

    now = get_current_timestamp()
    if timestamp > now:
        raise HTTPException(status_code=401, detail={"message": "Invalid session"})

    return user_id, timestamp


def find_username_by_user_id(user_id: str) -> str:
    # In учебной работе достаточно связать user_id с одной тестовой учётной записью.
    return "user123"


def get_authenticated_profile(request: Request, response: Response) -> dict:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail={"message": "Unauthorized"})

    user_id, last_activity = decode_session_token(token)
    now = get_current_timestamp()
    elapsed = now - last_activity

    if elapsed >= SESSION_MAX_AGE:
        raise HTTPException(status_code=401, detail={"message": "Session expired"})

    if elapsed >= SESSION_REFRESH_AFTER:
        set_session_cookie(response, user_id=user_id, timestamp=now)

    username = find_username_by_user_id(user_id)
    return build_profile(username=username, user_id=user_id)


def get_common_headers(request: Request) -> CommonHeaders:
    raw_headers = {
        "User-Agent": request.headers.get("user-agent"),
        "Accept-Language": request.headers.get("accept-language"),
    }

    if not raw_headers["User-Agent"] or not raw_headers["Accept-Language"]:
        raise HTTPException(status_code=400, detail="Missing required headers")

    try:
        return CommonHeaders.model_validate(raw_headers)
    except ValidationError as exc:
        first_error = exc.errors()[0]
        raise HTTPException(status_code=400, detail=first_error["msg"]) from exc


HeadersDep = Annotated[CommonHeaders, Depends(get_common_headers)]


async def parse_login_request(request: Request) -> LoginRequest:
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        payload = await request.json()
    elif "application/x-www-form-urlencoded" in content_type or "multipart/form-data" in content_type:
        payload = dict(await request.form())
    else:
        payload = await request.json()

    try:
        return LoginRequest.model_validate(payload)
    except ValidationError as exc:
        first_error = exc.errors()[0]
        raise HTTPException(status_code=400, detail=first_error["msg"]) from exc


@app.post("/create_user")
def create_user(user: UserCreate) -> UserCreate:
    return user


@app.get("/products/search")
def search_products(
    keyword: str,
    category: str | None = None,
    limit: int = 10,
) -> list[dict]:
    keyword_lower = keyword.lower()
    filtered = [
        product.model_dump()
        for product in SAMPLE_PRODUCTS
        if keyword_lower in product.name.lower()
        and (category is None or product.category.lower() == category.lower())
    ]
    return filtered[:limit]


@app.get("/product/{product_id}")
def get_product(product_id: int) -> dict:
    for product in SAMPLE_PRODUCTS:
        if product.product_id == product_id:
            return product.model_dump()
    raise HTTPException(status_code=404, detail="Product not found")


@app.post("/login")
async def login(request: Request, response: Response) -> dict:
    payload = await parse_login_request(request)
    user = USERS.get(payload.username)
    if not user or user["password"] != payload.password:
        raise HTTPException(status_code=401, detail={"message": "Unauthorized"})

    user_id = str(uuid4())
    now = get_current_timestamp()
    session_token = set_session_cookie(response, user_id=user_id, timestamp=now)

    return {
        "message": "Login successful",
        "session_token": session_token,
        "expires_in": SESSION_MAX_AGE,
    }


@app.get("/user")
def get_user(request: Request, response: Response) -> dict:
    return get_authenticated_profile(request, response)


@app.get("/profile")
def get_profile(request: Request, response: Response) -> dict:
    return get_authenticated_profile(request, response)


@app.get("/headers")
def read_headers(headers: HeadersDep) -> dict:
    return {
        "User-Agent": headers.user_agent,
        "Accept-Language": headers.accept_language,
    }


@app.get("/info")
def read_info(headers: HeadersDep, response: Response) -> dict:
    response.headers["X-Server-Time"] = datetime.now().replace(microsecond=0).isoformat()
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": headers.user_agent,
            "Accept-Language": headers.accept_language,
        },
    }
