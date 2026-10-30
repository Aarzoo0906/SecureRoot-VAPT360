from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="SecureRoot VAPT360 API",
    description="Centralized Vulnerability Assessment and Penetration Testing Platform",
    version="0.1.0"
)

# Frontend development server
origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"]
)


@app.get("/")
async def root():
    return {
        "message": "Welcome to SecureRoot VAPT360 API",
        "status": "running",
        "version": "0.1.0"
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "application": "SecureRoot VAPT360"
    }