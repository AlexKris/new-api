// Alibaba Cloud Bailian decision model (System One protocol):
// https://help.aliyun.com/zh/model-studio/decision-model-api
// https://help.aliyun.com/zh/model-studio/decision-model-preview
//
// Standard pay-as-you-go workspaces only. The channel Base URL is one of the
// standard endpoints listed at https://help.aliyun.com/zh/model-studio/base-url,
// optionally followed by /compatible-mode or /compatible-mode/v1:
//   https://{WorkspaceId}.<region>.maas.aliyuncs.com   workspace domain
//   https://trial.<region>.maas.aliyuncs.com           trial domain
//   https://dashscope.aliyuncs.com, dashscope-intl, dashscope-us,
//   cn-hongkong.dashscope.aliyuncs.com                 shared domains
// Token Plan and Coding Plan use their own domains and sk-sp- keys and are
// rejected: their keys fail on standard endpoints and vice versa.
//
// The model reads at most 65,536 input tokens and produces no output tokens.
// Submission reserves one token per UTF-16 code unit of the serialized state
// and questions, capped at that limit; the documented example measures 381
// code units for 125 tokens. Completion settles on usage.input_tokens. A
// response without a usable count reports usageMissing (usage-missing@1): the
// host settles at zero and marks the log for review instead of charging the
// estimate. Prices are configured by the administrator, never here.
const MODELS = ["decision-model-preview"];
const MAX_INPUT_TOKENS = 65536;
// Documented request limits: at most 16 questions, 1 to 255 choice options,
// and 2 to 255 score levels.
const MAX_QUESTIONS = 16;
const MAX_CHOICE_OPTIONS = 255;
const MIN_SCORE_LEVELS = 2;
const MAX_SCORE_LEVELS = 255;
const QUESTION_TYPES = ["choice", "noul", "score"];
const REQUEST_FIELDS = ["model", "state", "questions"];
const QUESTION_FIELDS = ["type", "instructions", "criteria"];

export const meta = {
  apiVersion: 1,
  key: "alibaba-decision",
  name: "Alibaba Bailian Decision",
  icon: "Bailian.Color",
  version: "1.0.0",
  author: { name: "chris" },
  description: {
    en: "Structured decisions with the Alibaba Cloud Bailian decision model, input priced per million tokens",
    zh: "阿里云百炼决策模型结构化判断，输入按每百万 token 计价",
  },
  auth: "api_key",
  models: MODELS,
  // The model reads the state object as serialized text, so member order is
  // part of the input. usage-missing@1 keeps missing usage from being billed
  // as the estimate; hosts without it refuse to load this plugin.
  requiredCapabilities: ["json-order@1", "usage-missing@1"],
  fetchMode: "per_task",
  routes: [
    {
      method: "POST",
      path: "/alibaba-decision/v1/systemone",
      type: "submit",
      decode: "decodeSystemOne",
      render: "renderSystemOne",
      retainResult: false,
    },
  ],
  usageSchema: {
    input_tokens: {
      type: "number",
      unit: "token",
      description: { en: "Input token unit price", zh: "输入 token 单价" },
    },
  },
  usageExamples: [{ label: "Decision", facts: { input_tokens: 1000 } }],
};

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rejectUnknownFields(value, allowed, label) {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) throw new Error("Unsupported " + label + " field: " + key);
  }
}

function validateQuestion(question) {
  if (!isObject(question) || !QUESTION_TYPES.includes(question.type)) throw new Error("Each question must have type choice, noul, or score");
  rejectUnknownFields(question, QUESTION_FIELDS, "question");
  if (question.instructions !== undefined && typeof question.instructions !== "string") throw new Error("Question instructions must be text");
  const criteria = question.criteria;
  if (question.type === "choice") {
    const count = isObject(criteria) ? Object.keys(criteria).length : 0;
    if (count < 1 || count > MAX_CHOICE_OPTIONS) throw new Error("Choice criteria must be an object with 1 to 255 options");
  } else if (question.type === "score") {
    if (!Array.isArray(criteria) || criteria.length < MIN_SCORE_LEVELS || criteria.length > MAX_SCORE_LEVELS)
      throw new Error("Score criteria must be an array of 2 to 255 levels");
  } else if (criteria !== undefined) {
    if (
      !isObject(criteria) ||
      Object.keys(criteria).some(function (key) {
        return key !== "true" && key !== "false";
      })
    )
      throw new Error("Noul criteria may only describe true and false");
  }
}

function validateRequest(body) {
  if (!isObject(body)) throw new Error("Request body must be a JSON object");
  rejectUnknownFields(body, REQUEST_FIELDS, "request");
  if (typeof body.model !== "string" || !body.model.trim()) throw new Error("model is required");
  if (typeof body.state !== "string" && (body.state === null || typeof body.state !== "object")) throw new Error("state must be text, an object, or an array");
  const ids = isObject(body.questions) ? Object.keys(body.questions) : [];
  if (ids.length < 1 || ids.length > MAX_QUESTIONS) throw new Error("questions must be an object with 1 to 16 questions");
  for (const id of ids) validateQuestion(body.questions[id]);
  return body;
}

function systemOneUrl(baseUrl) {
  const base = String(baseUrl || "")
    .replace(/\/+$/, "")
    .replace(/\/compatible-mode(\/v1)?$/, "");
  const authority = /^https?:\/\/([^/?#]+)/i.exec(base);
  if (!authority) throw new Error("Channel Base URL must be an absolute http(s) URL");
  const host = authority[1].replace(/:\d+$/, "").toLowerCase();
  if (host.endsWith(".aliyuncs.com") && (host.startsWith("token-plan.") || host.startsWith("coding.")))
    throw new Error("Token Plan and Coding Plan endpoints are not supported; use a standard Bailian workspace endpoint");
  return base + "/compatible-mode/v1/systemone";
}

export function buildSubmitRequest(ctx) {
  const body = validateRequest(ctx.requestBody);
  if (/^sk-sp-/.test(ctx.apiKey)) throw new Error("Token Plan API keys are not supported; use a standard Bailian workspace API key");
  return {
    url: systemOneUrl(ctx.baseUrl),
    method: "POST",
    headers: {
      Authorization: "Bearer " + ctx.apiKey,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: { model: ctx.upstreamModel || ctx.model, state: body.state, questions: body.questions },
  };
}

export function parseSubmitResponse(ctx, response) {
  const body = response.body;
  if (!isObject(body) || !isObject(body.answers)) throw new Error("Bailian decision response is missing answers");
  const questions = ctx.requestBody.questions;
  for (const id of Object.keys(questions)) {
    const answer = Object.prototype.hasOwnProperty.call(body.answers, id) ? body.answers[id] : null;
    if (!isObject(answer) || answer.type !== questions[id].type) throw new Error("Bailian decision response is missing a matching answer for a question");
  }
  if (!ctx.publicTaskId) throw new Error("Missing gateway request ID");
  // The vendor request_id identifies the call in Bailian support tickets; the
  // host keeps it as the private upstream id in the consume log.
  const upstreamId = typeof body.request_id === "string" && body.request_id ? body.request_id : ctx.publicTaskId;
  return {
    taskId: upstreamId,
    taskData: body,
    immediate: { status: "SUCCESS", progress: "100%" },
  };
}

export function extractUsage(ctx) {
  const body = validateRequest(ctx.requestBody);
  if (ctx.usagePurpose === "billing_ratios") return null;
  const estimate = JSON.stringify(body.state).length + JSON.stringify(body.questions).length;
  return { input_tokens: Math.min(MAX_INPUT_TOKENS, estimate) };
}

export function extractUsageOnComplete(ctx, result, body) {
  const tokens = isObject(body) && isObject(body.usage) ? body.usage.input_tokens : undefined;
  // An absent, fractional, negative or over-context count is not a
  // measurement; an explicit zero is.
  if (!Number.isInteger(tokens) || tokens < 0 || tokens > MAX_INPUT_TOKENS) return { usageMissing: true };
  return { input_tokens: tokens };
}

// API v1 requires polling hooks, but System One always completes synchronously.
export function buildQueryRequest() {
  throw new Error("Bailian decision model has no task retrieval endpoint");
}

export function parseTaskResult() {
  return { status: "UNKNOWN", reason: "Bailian decision model has no asynchronous tasks" };
}

export const native = {
  decodeSystemOne: function (ctx) {
    if (!ctx.body || ctx.body.kind !== "json") throw new Error("JSON body required");
    const body = validateRequest(ctx.body.value);
    return {
      kind: "submit",
      model: body.model,
      action: "systemone",
      requestBody: { model: body.model, state: body.state, questions: body.questions },
    };
  },
  renderSystemOne: function (ctx, task) {
    return task.data;
  },
  error: function (ctx, error) {
    return { error: { code: error.code, message: error.message }, request_id: error.requestId };
  },
};
