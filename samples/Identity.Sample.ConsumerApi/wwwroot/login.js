"use strict";

const texts = {
  "pt-BR": {
    title: "Login de exemplo",
    language: "Idioma",
    email: "E-mail",
    password: "Senha",
    signIn: "Entrar",
    code: "Código do autenticador",
    confirm: "Confirmar",
    mfaIntro: "Informe o código de 6 dígitos do aplicativo autenticador.",
    enrollmentIntro: "Cadastre esta chave no aplicativo autenticador e informe o código gerado.",
    signedIn: "Sessão iniciada. O access token fica só em memória e o refresh token no cookie HttpOnly.",
    callConsumer: "Chamar a API consumidora",
    refresh: "Renovar a sessão",
    logout: "Sair",
    notConfigured: "A sitekey do Turnstile não está configurada (Demo__TurnstileSiteKey).",
    challengeExpired: "O desafio expirou. Resolva-o novamente.",
    challengeError: "O widget do Turnstile não carregou. Recarregue a página.",
  },
  en: {
    title: "Sample login",
    language: "Language",
    email: "E-mail",
    password: "Password",
    signIn: "Sign in",
    code: "Authenticator code",
    confirm: "Confirm",
    mfaIntro: "Enter the 6-digit code from your authenticator app.",
    enrollmentIntro: "Add this key to your authenticator app and enter the generated code.",
    signedIn: "Signed in. The access token stays in memory and the refresh token in the HttpOnly cookie.",
    callConsumer: "Call the consumer API",
    refresh: "Renew the session",
    logout: "Sign out",
    notConfigured: "The Turnstile sitekey is not configured (Demo__TurnstileSiteKey).",
    challengeExpired: "The challenge expired. Solve it again.",
    challengeError: "The Turnstile widget did not load. Reload the page.",
  },
};

const state = { config: null, widgetId: null, csrf: null, accessToken: null, mfaToken: null, turnstileReady: false };
const element = (id) => document.getElementById(id);
const language = () => element("language").value;
const text = (key) => texts[language()][key];

function show(id) {
  for (const form of ["login-form", "mfa-form", "enrollment-form", "session"]) {
    element(form).hidden = form !== id;
  }
}

function report(status, payload) {
  element("output").textContent = `${status}\n${typeof payload === "string" ? payload : JSON.stringify(payload, null, 2)}`;
}

function translatePage() {
  document.documentElement.lang = language();
  for (const node of document.querySelectorAll("[data-text]")) {
    node.textContent = text(node.dataset.text);
  }
}

async function csrfToken() {
  const response = await fetch("/api/auth/csrf", { credentials: "include", headers: { "Accept-Language": language() } });
  state.csrf = (await response.json()).csrfToken;
  return state.csrf;
}

async function call(path, body, { csrf = true, bearer = false, method = "POST" } = {}) {
  const headers = { "Accept-Language": language() };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (csrf) headers["X-CSRF-TOKEN"] = await csrfToken();
  if (bearer && state.accessToken) headers.Authorization = `Bearer ${state.accessToken}`;
  const response = await fetch(path, { method, credentials: "include", headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const raw = await response.text();
  let payload = raw;
  try { payload = raw ? JSON.parse(raw) : ""; } catch { payload = raw; }
  return { status: response.status, payload };
}

function resetChallenge() {
  element("login-button").disabled = true;
  if (state.widgetId !== null && window.turnstile) window.turnstile.reset(state.widgetId);
}

function renderWidget() {
  if (!state.config || !state.turnstileReady || state.widgetId !== null) return;
  state.widgetId = window.turnstile.render("#turnstile", {
    sitekey: state.config.turnstileSiteKey,
    action: state.config.turnstileAction,
    language: language() === "en" ? "en" : "pt-br",
    callback: () => { element("login-button").disabled = false; },
    "expired-callback": () => { element("login-button").disabled = true; report("", text("challengeExpired")); },
    "error-callback": () => { report("", text("challengeError")); },
  });
}

window.onTurnstileLoad = () => {
  state.turnstileReady = true;
  renderWidget();
};

function handleAuthentication(result) {
  report(result.status, result.payload);
  if (result.status !== 200) return;
  if (result.payload.status === "authenticated") {
    state.accessToken = result.payload.accessToken;
    show("session");
  } else if (result.payload.status === "mfa_required") {
    state.mfaToken = result.payload.mfaToken;
    show("mfa-form");
  } else if (result.payload.status === "mfa_enrollment_required") {
    state.mfaToken = result.payload.mfaToken;
    beginEnrollment();
  }
}

async function beginEnrollment() {
  const result = await call("/api/auth/login/mfa/enrollment", { mfaToken: state.mfaToken });
  report(result.status, result.payload);
  if (result.status === 200) {
    element("enrollment-secret").textContent = result.payload.secret;
    show("enrollment-form");
  }
}

async function login(event) {
  event.preventDefault();
  const turnstileToken = window.turnstile.getResponse(state.widgetId);
  const result = await call("/api/auth/login", { email: element("email").value, password: element("password").value, turnstileToken });
  resetChallenge();
  handleAuthentication(result);
}

async function verifyMfa(event) {
  event.preventDefault();
  handleAuthentication(await call("/api/auth/login/mfa", { mfaToken: state.mfaToken, code: element("mfa-code").value }));
}

async function confirmEnrollment(event) {
  event.preventDefault();
  handleAuthentication(await call("/api/auth/login/mfa/enrollment/confirm", { mfaToken: state.mfaToken, code: element("enrollment-code").value }));
}

async function callConsumer() {
  const result = await call("api/orders", undefined, { csrf: false, bearer: true, method: "GET" });
  report(result.status, result.payload);
}

async function refresh() {
  const result = await call("/api/auth/refresh", {});
  report(result.status, result.payload);
  if (result.status === 200) state.accessToken = result.payload.accessToken;
}

async function logout() {
  const result = await call("/api/auth/logout", {});
  report(result.status, result.payload);
  state.accessToken = null;
  show("login-form");
}

async function start() {
  element("language").value = navigator.language?.toLowerCase().startsWith("en") ? "en" : "pt-BR";
  translatePage();
  element("language").addEventListener("change", translatePage);
  element("login-form").addEventListener("submit", login);
  element("mfa-form").addEventListener("submit", verifyMfa);
  element("enrollment-form").addEventListener("submit", confirmEnrollment);
  element("orders-button").addEventListener("click", callConsumer);
  element("refresh-button").addEventListener("click", refresh);
  element("logout-button").addEventListener("click", logout);

  const response = await fetch("demo-config", { headers: { "Accept-Language": language() } });
  if (!response.ok) {
    report(response.status, text("notConfigured"));
    return;
  }

  state.config = await response.json();
  renderWidget();
}

document.addEventListener("DOMContentLoaded", start);
