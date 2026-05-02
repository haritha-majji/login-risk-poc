import json

import httpx
from openai import OpenAI

from app.config import settings


class LLMClient:
    def __init__(self) -> None:
        provider = str(settings.llm_provider).strip().lower() or "huggingface"
        if provider != "huggingface":
            raise ValueError("llm_provider must be huggingface")
        self.provider = provider

    def analyze(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise TypeError("payload must be a dictionary")

        return self._analyze_huggingface(payload)

    def _build_prompt(self, payload: dict) -> tuple[str, str]:
        system_prompt = """
You are a login security risk analyst for an authentication platform.

Your task is to analyze exactly one login event using only the provided context.

Instructions:
- Focus only on login security indicators present in the input.
- Consider signals such as new device, unusual country, elevated failed attempts from the same IP, and failed credential verification.
- Do not invent facts.
- Be concise and deterministic.
- Return only valid JSON.
- Do not include markdown, code fences, headings, commentary, or extra text.

Required JSON format:
{
  "summary": "short explanation of the risk",
  "confidence": "low|medium|high"
}
""".strip()

        user_prompt = (
            "Analyze this login event and its context.\n"
            f"{json.dumps(payload, ensure_ascii=True)}"
        )
        return system_prompt, user_prompt

    def _analyze_groq(self, payload: dict) -> dict:
        self._require_value("groq_api_key", settings.groq_api_key)
        self._require_value("groq_model", settings.groq_model)
        self._require_value("groq_base_url", settings.groq_base_url)

        system_prompt, user_prompt = self._build_prompt(payload)
        client = OpenAI(
            api_key=settings.groq_api_key,
            base_url=settings.groq_base_url,
        )

        response = client.chat.completions.create(
            model=settings.groq_model,
            temperature=0.1,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
        )

        content = response.choices[0].message.content
        if not content:
            raise ValueError("Groq returned empty content")

        return self._parse_response(content)

    def _analyze_openai(self, payload: dict) -> dict:
        self._require_value("openai_api_key", settings.openai_api_key)
        self._require_value("openai_model", settings.openai_model)

        system_prompt, user_prompt = self._build_prompt(payload)
        client = OpenAI(api_key=settings.openai_api_key)

        response = client.chat.completions.create(
            model=settings.openai_model,
            temperature=0.1,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={"type": "json_object"},
        )

        content = response.choices[0].message.content
        if not content:
            raise ValueError("OpenAI returned empty content")

        return self._parse_response(content)

    def _analyze_huggingface(self, payload: dict) -> dict:
        self._require_value("huggingface_api_key", settings.huggingface_api_key)
        self._require_value("huggingface_model", settings.huggingface_model)
        self._require_value("huggingface_base_url", settings.huggingface_base_url)

        system_prompt, user_prompt = self._build_prompt(payload)
        headers = {
            "Authorization": f"Bearer {settings.huggingface_api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "inputs": f"{system_prompt}\n\n{user_prompt}",
            "parameters": {
                "max_new_tokens": 180,
                "temperature": 0.1,
                "return_full_text": False,
            },
        }

        url = (
            f"{str(settings.huggingface_base_url).rstrip('/')}/"
            f"{settings.huggingface_model}"
        )

        with httpx.Client(timeout=20.0) as client:
            response = client.post(url, headers=headers, json=body)
            response.raise_for_status()
            data = response.json()

        text = self._extract_huggingface_text(data)
        return self._parse_response(text)

    def _extract_huggingface_text(self, data: object) -> str:
        if isinstance(data, list) and data and isinstance(data[0], dict):
            text = data[0].get("generated_text")
            if isinstance(text, str) and text.strip():
                return text.strip()

        if isinstance(data, dict):
            text = data.get("generated_text")
            if isinstance(text, str) and text.strip():
                return text.strip()

        raise ValueError("Hugging Face response does not contain generated_text")

    def _parse_response(self, raw_text: str) -> dict:
        parsed = json.loads(raw_text)

        if not isinstance(parsed, dict):
            raise ValueError("LLM response must be a JSON object")

        summary = parsed.get("summary")
        confidence = parsed.get("confidence")

        if not isinstance(summary, str) or not summary.strip():
            raise ValueError("LLM response missing valid summary")

        if confidence not in {"low", "medium", "high"}:
            raise ValueError(
                "LLM response confidence must be one of: low, medium, high"
            )

        return {
            "summary": summary.strip(),
            "confidence": confidence,
        }

    def _require_value(self, name: str, value: object) -> None:
        if value is None:
            raise ValueError(f"{name} is required")
        if isinstance(value, str) and not value.strip():
            raise ValueError(f"{name} is required")