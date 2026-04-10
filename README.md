# TrustScan — AI-Powered Scam Detection Prototype

TrustScan is a frontend prototype that helps users analyze suspicious messages, job offers, and call transcripts using Gemini. It returns a trust score, scam classification, red flags, and a recommended action.

## Features

- Multi-mode scan input:
  - Text / link messages
  - Job listings
  - Call transcript text
- AI-generated analysis with:
  - Trust score (`0-100`)
  - Verdict
  - Red flags
  - Scam type
  - Recommended action
- Scam education section with common scam categories and prevention tips
- In-app scam report form flow
- Local scan history (last 5 scans)

## Tech Stack

- React 19 + TypeScript
- Vite 6
- Tailwind CSS 4
- Gemini API via `@google/genai`
- `motion` for UI animation

## Prerequisites

- Node.js 18+ (recommended)
- npm
- A Gemini API key

## Getting Started

1. Install dependencies:
   - `npm install`
2. Create your local env file:
   - `cp .env.example .env.local`
3. Set your Gemini key in `.env.local`:
   - `GEMINI_API_KEY="your_key_here"`
4. Start the development server:
   - `npm run dev`
5. Open the app:
   - `http://localhost:3000`

## Available Scripts

- `npm run dev`: Start Vite dev server on port `3000`
- `npm run build`: Create production build in `dist/`
- `npm run preview`: Preview the production build
- `npm run lint`: Run TypeScript type-check (`tsc --noEmit`)
- `npm run clean`: Remove build artifacts (`dist/`)

## Environment Variables

The project includes `.env.example` with supported variables:

- `GEMINI_API_KEY` (required): Used to call Gemini for scam analysis.
- `APP_URL` (optional/runtime): App host URL for deployment/runtime contexts.

## Project Structure

- `src/main.tsx`: App bootstrap entry
- `src/App.tsx`: Core UI and scan/report/history logic
- `src/index.css`: Global styles and Tailwind import
- `vite.config.ts`: Vite config and environment variable wiring

## Notes

- The API key entered in the app is saved in browser local storage (`trustscan_api_key`) for convenience.
- Scan history is also stored locally (`trustscan_history`).
- The report submission flow is currently frontend-only in this prototype (no backend persistence yet).
