"""Small FastAPI app used as a vulnerability scan target. Do not deploy."""
import io

from fastapi import FastAPI, File, UploadFile
from fastapi.responses import HTMLResponse, Response
from jinja2 import Template
from PIL import Image

app = FastAPI(title="vuln-sample-app")

PAGE = Template("<h1>Hello {{ name }}</h1>", autoescape=True)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index(name: str = "world"):
    return PAGE.render(name=name)


@app.post("/thumbnail")
def thumbnail(image: UploadFile = File(...)):
    img = Image.open(image.file).convert("RGB")
    img.thumbnail((128, 128))
    out = io.BytesIO()
    img.save(out, format="PNG")
    return Response(out.getvalue(), media_type="image/png")
