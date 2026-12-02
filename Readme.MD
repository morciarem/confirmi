# Confirmi

Confirmi is a web app for online shop owners. Owners manage their inventory in one place. An AI chatbot helps their customers with product questions and confirms orders automatically, based on what is in stock.

**Status:** work in progress. Right now the backend (FastAPI) has owner signup with email verification, login, and rate limiting.

## 1. Create the `.env` file

Create a file called `.env` in the main folder (next to `compose.yaml`) follow the `.env.example`:

```
DATABASE_URL=postgresql://user:password@localhost:5432/confirmi
FRONTEND_URL=http://localhost:3000
SECRET_KEY=put-a-long-random-text-here
SENDER_EMAIL=your-gmail-address@gmail.com
SENDER_PASSWORD=your-gmail-app-password
```

- `SECRET_KEY`: any long random text. You can create one with `python -c "import secrets; print(secrets.token_hex(32))"`.
- `SENDER_PASSWORD`: a Gmail app password, not your normal Gmail password. The app uses it to send verification emails.
- `DATABASE_URL`: this value is only used when you run the app without Docker. With Docker, `compose.yaml` sets its own database address.

Never commit the `.env` file. It is already in `.gitignore`.

## 2. Run the app with Docker

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/). Then, from the main folder, run:

```bash
docker compose up --build
```

Open http://localhost:8000/docs to see the API.

To stop the app, press `Ctrl+C`, then run:

```bash
docker compose down
```