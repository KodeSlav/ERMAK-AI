#!/usr/bin/env node
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "fs";
import { homedir } from "os";
import { join, dirname } from "path";

const DATA_DIR = join(homedir(), ".config", "opencode", "mcp", "vzlom_mcp");
const DATA_FILE = join(DATA_DIR, "data.json");

if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });

function load() {
  if (!existsSync(DATA_FILE)) return { dorks: [], payloads: [], targets: [], insights: [], dork_categories: [] };
  return JSON.parse(readFileSync(DATA_FILE, "utf8"));
}

function save(data) {
  writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
}

const server = new Server({ name: "vzlom_mcp", version: "1.0.0" }, {
  capabilities: { tools: {} },
});

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "save_dork",
      description: "Сохранить Google Dork с категорией",
      inputSchema: {
        type: "object",
        properties: {
          dork: { type: "string", description: "Google Dork запрос" },
          category: { type: "string", description: "Категория: basic/sqli/error-based/cms/config/api/monster" },
          description: { type: "string", description: "Описание" },
          tags: { type: "array", items: { type: "string" }, description: "Теги" },
        },
        required: ["dork", "category"],
      },
    },
    {
      name: "search_dorks",
      description: "Поиск по сохранённым доркам",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string", description: "Текст для поиска" },
          category: { type: "string", description: "Фильтр по категории" },
          limit: { type: "number", description: "Лимит результатов" },
        },
      },
    },
    {
      name: "save_payload",
      description: "Сохранить пейлоад/эксплоит",
      inputSchema: {
        type: "object",
        properties: {
          name: { type: "string", description: "Название" },
          payload: { type: "string", description: "Код пейлоада" },
          type: { type: "string", description: "Тип: sqli/xss/rce/lfi/ssrf/idor/auth-bypass" },
          target_type: { type: "string", description: "Для чего: php/aspx/asp/jsp/generic" },
          description: { type: "string", description: "Описание" },
          tags: { type: "array", items: { type: "string" } },
        },
        required: ["name", "payload", "type"],
      },
    },
    {
      name: "search_payloads",
      description: "Поиск пейлоадов",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string" },
          type: { type: "string", description: "Тип: sqli/xss/rce/lfi/ssrf" },
          target_type: { type: "string" },
          limit: { type: "number" },
        },
      },
    },
    {
      name: "save_target",
      description: "Сохранить цель для разведки",
      inputSchema: {
        type: "object",
        properties: {
          url: { type: "string", description: "URL цели" },
          name: { type: "string", description: "Название/описание" },
          source: { type: "string", description: "Откуда взято: dork/manual/referral" },
          tech: { type: "string", description: "Технологии: php/asp/net/joomla/wp" },
          status: { type: "string", description: "Статус: new/scanned/vuln/patched" },
          notes: { type: "string", description: "Заметки" },
        },
        required: ["url", "name"],
      },
    },
    {
      name: "search_targets",
      description: "Поиск целей",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string" },
          tech: { type: "string" },
          status: { type: "string" },
          source: { type: "string" },
          limit: { type: "number" },
        },
      },
    },
    {
      name: "save_insight",
      description: "Сохранить инсайт/технику/находку по взлому",
      inputSchema: {
        type: "object",
        properties: {
          title: { type: "string", description: "Заголовок" },
          content: { type: "string", description: "Описание техники" },
          type: { type: "string", description: "Тип: technique/vuln/observation/news" },
          tags: { type: "array", items: { type: "string" } },
        },
        required: ["title", "content", "type"],
      },
    },
    {
      name: "search_insights",
      description: "Поиск инсайтов",
      inputSchema: {
        type: "object",
        properties: {
          query: { type: "string" },
          type: { type: "string" },
          limit: { type: "number" },
        },
      },
    },
    {
      name: "list_categories",
      description: "Показать все категории и количество записей",
      inputSchema: { type: "object", properties: {} },
    },
    {
      name: "get_stats",
      description: "Статистика хранилища VZLOM_MCP",
      inputSchema: { type: "object", properties: {} },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  const data = load();
  let result;

  switch (name) {
    case "save_dork": {
      const entry = { id: generateId(), dork: args.dork, category: args.category, description: args.description || "", tags: args.tags || [], created: new Date().toISOString() };
      data.dorks.push(entry);
      save(data);
      result = { content: [{ type: "text", text: `Dork saved: id=${entry.id}, category=${args.category}` }] };
      break;
    }
    case "search_dorks": {
      let results = data.dorks;
      if (args.query) {
        const q = args.query.toLowerCase();
        results = results.filter(r => r.dork.toLowerCase().includes(q) || r.description.toLowerCase().includes(q) || r.tags.some(t => t.toLowerCase().includes(q)));
      }
      if (args.category) results = results.filter(r => r.category === args.category);
      if (args.limit) results = results.slice(0, args.limit);
      result = { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
      break;
    }
    case "save_payload": {
      const entry = { id: generateId(), name: args.name, payload: args.payload, type: args.type, target_type: args.target_type || "generic", description: args.description || "", tags: args.tags || [], created: new Date().toISOString() };
      data.payloads.push(entry);
      save(data);
      result = { content: [{ type: "text", text: `Payload saved: id=${entry.id}, name=${args.name}, type=${args.type}` }] };
      break;
    }
    case "search_payloads": {
      let results = data.payloads;
      if (args.query) {
        const q = args.query.toLowerCase();
        results = results.filter(r => r.name.toLowerCase().includes(q) || r.payload.toLowerCase().includes(q) || r.description.toLowerCase().includes(q));
      }
      if (args.type) results = results.filter(r => r.type === args.type);
      if (args.target_type) results = results.filter(r => r.target_type === args.target_type);
      if (args.limit) results = results.slice(0, args.limit);
      result = { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
      break;
    }
    case "save_target": {
      const entry = { id: generateId(), url: args.url, name: args.name, source: args.source || "manual", tech: args.tech || "", status: args.status || "new", notes: args.notes || "", created: new Date().toISOString() };
      data.targets.push(entry);
      save(data);
      result = { content: [{ type: "text", text: `Target saved: id=${entry.id}, name=${args.name}` }] };
      break;
    }
    case "search_targets": {
      let results = data.targets;
      if (args.query) {
        const q = args.query.toLowerCase();
        results = results.filter(r => r.url.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || r.notes.toLowerCase().includes(q));
      }
      if (args.tech) results = results.filter(r => r.tech === args.tech);
      if (args.status) results = results.filter(r => r.status === args.status);
      if (args.source) results = results.filter(r => r.source === args.source);
      if (args.limit) results = results.slice(0, args.limit);
      result = { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
      break;
    }
    case "save_insight": {
      const entry = { id: generateId(), title: args.title, content: args.content, type: args.type, tags: args.tags || [], created: new Date().toISOString() };
      data.insights.push(entry);
      save(data);
      result = { content: [{ type: "text", text: `Insight saved: id=${entry.id}, title=${args.title}` }] };
      break;
    }
    case "search_insights": {
      let results = data.insights;
      if (args.query) {
        const q = args.query.toLowerCase();
        results = results.filter(r => r.title.toLowerCase().includes(q) || r.content.toLowerCase().includes(q));
      }
      if (args.type) results = results.filter(r => r.type === args.type);
      if (args.limit) results = results.slice(0, args.limit);
      result = { content: [{ type: "text", text: JSON.stringify(results, null, 2) }] };
      break;
    }
    case "list_categories": {
      const cats = {};
      data.dorks.forEach(d => { cats[d.category] = (cats[d.category] || 0) + 1; });
      const payloadTypes = {};
      data.payloads.forEach(p => { payloadTypes[p.type] = (payloadTypes[p.type] || 0) + 1; });
      result = { content: [{ type: "text", text: JSON.stringify({
        dork_categories: cats,
        payload_types: payloadTypes,
        total_dorks: data.dorks.length,
        total_payloads: data.payloads.length,
        total_targets: data.targets.length,
        total_insights: data.insights.length,
      }, null, 2) }] };
      break;
    }
    case "get_stats": {
      result = { content: [{ type: "text", text: JSON.stringify({
        total_dorks: data.dorks.length,
        total_payloads: data.payloads.length,
        total_targets: data.targets.length,
        total_insights: data.insights.length,
        file: DATA_FILE,
      }, null, 2) }] };
      break;
    }
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
  return result;
});

const transport = new StdioServerTransport();
await server.connect(transport);
