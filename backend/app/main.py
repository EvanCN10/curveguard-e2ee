"""
Entry point utama FastAPI untuk backend CurveGuard (`curveguard-e2ee`).

Menginisialisasi aplikasi FastAPI, mengonfigurasi CORS untuk frontend Next.js,
dan mendaftarkan seluruh route REST dan WebSocket.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router

# Inisialisasi aplikasi FastAPI dengan metadata dokumentasi OpenAPI
app = FastAPI(
    title="CurveGuard E2EE API",
    description="Backend ECC (ECDH + ECDSA NIST P-256, HKDF, AES-256-GCM) dan Attacker/Relay View",
    version="1.0.0",
)

# Konfigurasi CORS agar frontend Next.js di localhost:3000 dapat mengakses API dan WebSocket
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Daftarkan seluruh endpoint API dan WebSocket
app.include_router(router)
