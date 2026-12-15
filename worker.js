// worker.js
const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};

function jsonRes(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: JSON_HEADERS });
}

function extractJsonArray(rawText) {
  const txt = String(rawText || "").trim();
  const fenced = txt.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : txt;
  const start = candidate.indexOf("[");
  const end = candidate.lastIndexOf("]");
  if (start >= 0 && end > start) {
    return JSON.parse(candidate.slice(start, end + 1));
  }
  const parsed = JSON.parse(candidate);
  if (Array.isArray(parsed)) return parsed;
  if (parsed && Array.isArray(parsed.courses)) return parsed.courses;
  return [];
}

function normalizeParsedCourse(c) {
  if (!c || typeof c !== "object") return null;
  const name = String(c.name || c.title || c.course || "").trim();
  if (!name) return null;
  let day = Number(c.day || c.weekday || c.dayOfWeek);
  if (!Number.isFinite(day) || day < 1 || day > 7) day = 1;
  const startPeriod = Math.max(0, Math.min(16, Number(c.startPeriod) || 0));
  const endPeriod = Math.max(startPeriod, Math.min(16, Number(c.endPeriod) || startPeriod));
  const startTime = /^\d{1,2}:\d{2}$/.test(String(c.startTime || "").trim())
    ? String(c.startTime).trim().replace(/^(\d):/, "0$1:")
    : "";
  const endTime = /^\d{1,2}:\d{2}$/.test(String(c.endTime || "").trim())
    ? String(c.endTime).trim().replace(/^(\d):/, "0$1:")
    : "";
  const weekStart = Math.max(1, Math.min(30, Number(c.weekStart) || 1));
  const weekEnd = Math.max(weekStart, Math.min(30, Number(c.weekEnd) || 16));
  let weekType = String(c.weekType || "all").toLowerCase();
  if (weekType !== "odd" && weekType !== "even") weekType = "all";
  return {
    name,
    day: Math.round(day),
    startPeriod: Math.round(startPeriod),
    endPeriod: Math.round(endPeriod),
    startTime,
    endTime,
    location: String(c.location || c.room || "").trim(),
    teacher: String(c.teacher || "").trim(),
    weekStart: Math.round(weekStart),
    weekEnd: Math.round(weekEnd),
    weekType
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const p = url.pathname;
    if (
      p === "/worker.js" ||
      p === "/wrangler.toml" ||
      p === "/wrangler.jsonc" ||
      p === "/.assetsignore" ||
      p.startsWith("/.git") ||
      p.startsWith("/.wrangler") ||
      p.startsWith("/widget-") ||
      p.startsWith("/iphone-widget-") ||
      p.includes(".backup-")
    ) {
      return new Response("Not Found", { status: 404 });
    }

    // 1. 多设备数据云同步接口
    if (url.pathname === "/api/sync") {
      if (!env.OWN_KV) {
        return jsonRes(
          { ok: false, error: "尚未绑定 OWN_KV 存储空间，请检查 wrangler.toml 配置" },
          500
        );
      }
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (!token || token.length < 8 || token.length > 128) {
        return jsonRes({ ok: false, error: "令牌无效（长度需为 8~128 位）" }, 401);
      }
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode("own_private_space_v1:" + token)
      );
      const hashHex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      const kvKey = "space_" + hashHex;

      if (request.method === "GET") {
        const raw = await env.OWN_KV.get(kvKey);
        if (!raw) {
          return jsonRes({ ok: true, exists: false, data: null });
        }
        return jsonRes({ ok: true, exists: true, data: JSON.parse(raw) });
      }

      if (request.method === "POST") {
        try {
          const body = await request.json();
          if (!body || typeof body !== "object" || !body.data || typeof body.data !== "object") {
            return jsonRes({ ok: false, error: "提交数据格式无效" }, 400);
          }
          const d = body.data;
          const payload = {
            items: Array.isArray(d.items) ? d.items : [],
            clothes: Array.isArray(d.clothes) ? d.clothes : [],
            outfits: Array.isArray(d.outfits) ? d.outfits : [],
            packingLists: Array.isArray(d.packingLists) ? d.packingLists : [],
            tasks: Array.isArray(d.tasks) ? d.tasks : [],
            externalEvents: Array.isArray(d.externalEvents) ? d.externalEvents : [],
            dailyReminders: Array.isArray(d.dailyReminders) ? d.dailyReminders : [],
            focusLogs: Array.isArray(d.focusLogs) ? d.focusLogs.slice(0, 500) : [],
            timetable: d.timetable && typeof d.timetable === "object" ? d.timetable : null,
            todoSettings: d.todoSettings && typeof d.todoSettings === "object" ? d.todoSettings : null,
            categories: d.categories && typeof d.categories === "object" ? d.categories : null,
            scenarios: d.scenarios && typeof d.scenarios === "object" ? d.scenarios : null,
            locations: d.locations && typeof d.locations === "object" ? d.locations : null,
            updatedAt: Number(d.updatedAt) || Date.now()
          };
          await env.OWN_KV.put(kvKey, JSON.stringify(payload));
          return jsonRes({ ok: true, updatedAt: payload.updatedAt });
        } catch (err) {
          return jsonRes({ ok: false, error: "保存失败：" + (err.message || "未知错误") }, 500);
        }
      }
      return jsonRes({ ok: false, error: "不支持的请求方法" }, 405);
    }

    // 1.5 iPhone 桌面小组件轻量数据接口（不返回图片，约 1~2KB，防 iOS 内存超限）
    if (url.pathname === "/api/widget") {
      if (request.method !== "GET") {
        return jsonRes({ ok: false, error: "仅支持 GET 请求" }, 405);
      }
      if (!env.OWN_KV) {
        return jsonRes({ ok: false, error: "尚未绑定 OWN_KV 存储空间" }, 500);
      }
      const auth = request.headers.get("Authorization") || "";
      const token = (auth.startsWith("Bearer ") ? auth.slice(7).trim() : "") || (url.searchParams.get("token") || "").trim();
      if (!token || token.length < 8 || token.length > 128) {
        return jsonRes({ ok: false, error: "请提供有效的同步令牌" }, 401);
      }
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode("own_private_space_v1:" + token)
      );
      const hashHex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      const raw = await env.OWN_KV.get("space_" + hashHex);
      const d = raw ? JSON.parse(raw) : {};

      // 默认按北京时间 (UTC+8) 计算今日日期
      const nowCst = new Date(Date.now() + 8 * 3600 * 1000);
      const pad = (n) => String(n).padStart(2, "0");
      const today = url.searchParams.get("date") || `${nowCst.getUTCFullYear()}-${pad(nowCst.getUTCMonth() + 1)}-${pad(nowCst.getUTCDate())}`;
      const [ty, tm, td] = today.split("-").map(Number);
      const targetDateObj = new Date(Date.UTC(ty, tm - 1, td));
      const targetDow = targetDateObj.getUTCDay();

      const tasks = Array.isArray(d.tasks) ? d.tasks : [];
      const isOnToday = (t) => {
        if (!t || t.deletedAt > 0 || t.archived) return false;
        if (!t.date) return true; // 未排程也纳入看板
        const rep = t.repeat || "none";
        if (rep === "none") {
          if (t.date === today) return true;
          if (t.autoPostpone && !t.completed && t.date < today) return true;
          return false;
        }
        if (today < t.date) return false;
        const [sy, sm, sd] = t.date.split("-").map(Number);
        const startObj = new Date(Date.UTC(sy, sm - 1, sd));
        if (rep === "daily") return true;
        if (rep === "workdays") return targetDow >= 1 && targetDow <= 5;
        if (rep === "weekly") return targetDow === startObj.getUTCDay();
        if (rep === "monthly") {
          const lastDay = new Date(Date.UTC(ty, tm, 0)).getUTCDate();
          return td === Math.min(sd, lastDay);
        }
        if (rep === "yearly") return tm === sm && td === sd;
        if (rep === "custom_weekdays") return Array.isArray(t.repeatDays) && t.repeatDays.includes(targetDow);
        return false;
      };
      const isDone = (t) => {
        if (t.repeat && t.repeat !== "none") return !!(t.completedDates && t.completedDates[today]);
        return !!t.completed;
      };

      const quadrants = { q1: [], q2: [], q3: [], q4: [], inbox: [] };
      let remainCount = 0;
      let doneCount = 0;
      const openList = [];

      for (const t of tasks) {
        if (!isOnToday(t)) continue;
        const done = isDone(t);
        if (done) doneCount++;
        else remainCount++;
        const q = ["q1", "q2", "q3", "q4", "inbox"].includes(t.quadrant) ? t.quadrant : "inbox";
        const slim = {
          title: String(t.title || "").slice(0, 40),
          startTime: t.startTime || "",
          done,
          quadrant: q
        };
        if (!done) {
          openList.push(slim);
          if (quadrants[q].length < 5) quadrants[q].push(slim);
        }
      }

      const qOrder = { q1: 1, q2: 2, q3: 3, q4: 4, inbox: 5 };
      openList.sort((a, b) => (qOrder[a.quadrant] - qOrder[b.quadrant]) || (a.startTime || "99:99").localeCompare(b.startTime || "99:99"));

      const items = Array.isArray(d.items) ? d.items : [];
      const lowAll = items
        .filter((i) => i && (i.status === "用完" || i.status === "偏低" || Number(i.quantity) <= 0));
      const lowItems = lowAll
        .slice(0, 6)
        .map((i) => ({ name: i.name, qty: Number(i.quantity) || 0, unit: i.unit || "件", status: i.status || "偏低" }));

      const expAll = items
        .filter((i) => {
          if (!i || !i.expiryDate) return false;
          const diff = Math.ceil((new Date(i.expiryDate + "T00:00:00Z").getTime() - targetDateObj.getTime()) / 86400000);
          return diff <= 14;
        });
      const expiringItems = expAll
        .slice(0, 6)
        .map((i) => ({ name: i.name, expiryDate: i.expiryDate }));

      const clothes = Array.isArray(d.clothes) ? d.clothes : [];
      const clothTotalQty = clothes.reduce((a, c) => a + Math.max(1, Number(c && c.quantity) || 1), 0);
      const clothTotalValue = Number(
        clothes.reduce((a, c) => a + (Number(c && c.price) || 0) * Math.max(1, Number(c && c.quantity) || 1), 0).toFixed(2)
      );
      const unwornList = clothes.filter((c) => (Number(c && c.wearCount) || 0) === 0);
      const topWornClothes = clothes
        .slice()
        .sort((a, b) => (Number(b && b.wearCount) || 0) - (Number(a && a.wearCount) || 0))
        .slice(0, 4)
        .map((c) => ({
          name: String((c && c.name) || "").slice(0, 24),
          wearCount: Number(c && c.wearCount) || 0,
          mainCat: String((c && c.mainCat) || ""),
          price: Number(c && c.price) || 0
        }));
      const unwornSample = unwornList.slice(0, 3).map((c) => ({
        name: String((c && c.name) || "").slice(0, 24),
        mainCat: String((c && c.mainCat) || "")
      }));

      const nowHHMM = `${pad(nowCst.getUTCHours())}:${pad(nowCst.getUTCMinutes())}`;
      const extEvents = Array.isArray(d.externalEvents) ? d.externalEvents : [];
      const tomorrowObj = new Date(targetDateObj.getTime() + 86400000);
      const tomorrowStr = `${tomorrowObj.getUTCFullYear()}-${pad(tomorrowObj.getUTCMonth() + 1)}-${pad(tomorrowObj.getUTCDate())}`;

      const getClassesForDate = (dateStr, dateObjUtc) => {
        const tt = d.timetable && typeof d.timetable === "object" ? d.timetable : null;
        if (tt && Array.isArray(tt.courses) && tt.courses.length > 0 && tt.termStart) {
          const [sy, sm, sd] = String(tt.termStart).split("-").map(Number);
          const startUtc = new Date(Date.UTC(sy, sm - 1, sd));
          const startDow = startUtc.getUTCDay();
          const diffMon = startDow === 0 ? -6 : 1 - startDow;
          const baseMonMs = startUtc.getTime() + diffMon * 86400000;
          const wkNum = Math.floor((dateObjUtc.getTime() - baseMonMs) / (7 * 86400000)) + 1;
          const dow1to7 = dateObjUtc.getUTCDay() === 0 ? 7 : dateObjUtc.getUTCDay();
          const bells = Array.isArray(tt.bells) ? tt.bells : [];
          const findBell = (p) => bells.find((b) => Number(b && b.p) === Number(p));
          const list = tt.courses
            .filter((c) => {
              if (!c || Number(c.day) !== dow1to7) return false;
              const ws = Number(c.weekStart) || 1;
              const we = Number(c.weekEnd) || 16;
              if (wkNum < ws || wkNum > we) return false;
              if (c.weekType === "odd" && wkNum % 2 === 0) return false;
              if (c.weekType === "even" && wkNum % 2 === 1) return false;
              return true;
            })
            .map((c) => {
              const sp = Number(c.startPeriod) || 0;
              const ep = Number(c.endPeriod) || sp;
              const bStart = sp ? findBell(sp) : null;
              const bEnd = ep ? findBell(ep) : null;
              return {
                title: String(c.name || "").slice(0, 28),
                startPeriod: sp,
                endPeriod: ep,
                startTime: c.startTime || (bStart && bStart.s) || "",
                endTime: c.endTime || (bEnd && bEnd.e) || "",
                location: String(c.location || "").slice(0, 24),
                weekType: c.weekType || "all"
              };
            })
            .sort((a, b) => (a.startTime || "99:99").localeCompare(b.startTime || "99:99") || (a.startPeriod - b.startPeriod));
          return { weekNum: Math.max(1, wkNum), list };
        }
        const fallbackList = extEvents
          .filter((ev) => ev && ev.date === dateStr && ev.calendarName === "课程表")
          .sort((a, b) => (a.startTime || "99:99").localeCompare(b.startTime || "99:99"))
          .map((ev) => ({
            title: String(ev.title || "").slice(0, 32),
            startPeriod: 0,
            endPeriod: 0,
            startTime: ev.startTime || "",
            endTime: ev.endTime || "",
            location: "",
            weekType: "all"
          }));
        return { weekNum: 1, list: fallbackList };
      };

      const todayClassInfo = getClassesForDate(today, targetDateObj);
      const tomorrowClassInfo = getClassesForDate(tomorrowStr, tomorrowObj);
      const todayClasses = todayClassInfo.list;
      const tomorrowClasses = tomorrowClassInfo.list;
      const nextClass =
        todayClasses.find((ev) => !ev.endTime || ev.endTime >= nowHHMM) ||
        null;

      const focusLogs = Array.isArray(d.focusLogs) ? d.focusLogs : [];
      const todayFocusMin = focusLogs
        .filter((f) => f && f.date === today)
        .reduce((a, f) => a + (Number(f.minutes) || 0), 0);

      return jsonRes({
        ok: true,
        today,
        remainCount,
        doneCount,
        nextUp: openList[0] || null,
        nextClass: nextClass
          ? { title: String(nextClass.title || "").slice(0, 36), startTime: nextClass.startTime || "", endTime: nextClass.endTime || "", location: nextClass.location || "" }
          : null,
        timetableWeek: todayClassInfo.weekNum,
        todayClasses,
        tomorrowClasses,
        todayFocusMin: Math.round(todayFocusMin),
        topTasks: openList.slice(0, 6),
        quadrants,
        lowItems,
        lowTotalCount: lowAll.length,
        expiringItems,
        expiringTotalCount: expAll.length,
        itemCount: items.length,
        clothCount: clothes.length,
        clothTotalQty,
        clothTotalValue,
        unwornCount: unwornList.length,
        topWornClothes,
        unwornSample,
        outfitCount: Array.isArray(d.outfits) ? d.outfits.length : 0,
        packingCount: Array.isArray(d.packingLists) ? d.packingLists.length : 0,
        updatedAt: Number(d.updatedAt) || 0
      });
    }

    // 2. 课程表图片 AI 识别接口（Cloudflare Workers AI）
    if (url.pathname === "/api/parse-timetable") {
      if (request.method !== "POST") {
        return jsonRes({ ok: false, error: "仅支持 POST 请求" }, 405);
      }
      if (!env.AI) {
        return jsonRes(
          { ok: false, error: "尚未绑定 Workers AI（请确认 wrangler.toml 已添加 [ai] binding = \"AI\" 并完成部署）" },
          500
        );
      }
      // 基础防跨站滥用：仅允许同源页面或携带有效令牌的请求
      const origin = request.headers.get("Origin") || "";
      const auth = request.headers.get("Authorization") || "";
      const hasToken = auth.startsWith("Bearer ") && auth.slice(7).trim().length >= 8;
      if (origin && origin !== url.origin && !hasToken) {
        return jsonRes({ ok: false, error: "拒绝跨站调用识图接口" }, 403);
      }

      try {
        const body = await request.json();
        const image = String((body && body.image) || "").trim();
        if (!/^data:image\/(jpeg|jpg|png|webp);base64,[a-zA-Z0-9+/=]+$/.test(image)) {
          return jsonRes({ ok: false, error: "请上传有效的 JPG / PNG / WebP 课程表图片" }, 400);
        }
        if (image.length > 4.5 * 1024 * 1024) {
          return jsonRes({ ok: false, error: "图片过大，请压缩后再试" }, 413);
        }

        const promptText = [
          "你是一个精准的中文高校课程表识别助手。请仔细识别图片中的每一门课程，只输出一个严格的 JSON 数组，不要输出任何解释或多余文字。",
          "数组中每个对象的字段格式如下：",
          "{",
          '  "name": "课程名称",',
          '  "day": 1,              // 星期几：1=周一, 2=周二, 3=周三, 4=周四, 5=周五, 6=周六, 7=周日',
          '  "startPeriod": 1,      // 开始节次（数字，如第1-2节填1；若图片只标具体时间可填0）',
          '  "endPeriod": 2,        // 结束节次（数字，如第1-2节填2；若无填0）',
          '  "startTime": "",       // 若图片明确标有开始时间则填 HH:MM（如 08:00），否则留空字符串 ""',
          '  "endTime": "",         // 若图片明确标有结束时间则填 HH:MM（如 09:40），否则留空字符串 ""',
          '  "location": "教A-201", // 教室/地点，无则留空',
          '  "teacher": "张老师",   // 任课教师，无则留空',
          '  "weekStart": 1,        // 起始周（默认1）',
          '  "weekEnd": 16,         // 结束周（默认16）',
          '  "weekType": "all"      // "all"=每周, "odd"=单周, "even"=双周',
          "}",
          "请务必准确对应横向的星期列与纵向的节次行，同一门课在不同天出现时拆成多条记录。"
        ].join("\n");

        const modelsToTry = [
          "@cf/mistralai/mistral-small-3.1-24b-instruct",
          "@cf/meta/llama-3.2-11b-vision-instruct"
        ];

        let lastErr = null;
        let usedModel = "";
        let rawReply = "";

        for (const modelName of modelsToTry) {
          try {
            const aiRes = await env.AI.run(modelName, {
              messages: [
                {
                  role: "user",
                  content: [
                    { type: "text", text: promptText },
                    { type: "image_url", image_url: { url: image } }
                  ]
                }
              ],
              max_tokens: 4096,
              temperature: 0.1
            });
            rawReply =
              (aiRes && typeof aiRes.response === "string" && aiRes.response) ||
              (aiRes && aiRes.choices && aiRes.choices[0] && aiRes.choices[0].message && aiRes.choices[0].message.content) ||
              "";
            if (rawReply) {
              usedModel = modelName;
              break;
            }
          } catch (mErr) {
            lastErr = mErr;
          }
        }

        if (!rawReply) {
          return jsonRes(
            { ok: false, error: "AI 识别调用失败：" + ((lastErr && lastErr.message) || "请稍后重试或使用粘贴 JSON 方式") },
            502
          );
        }

        let arr = [];
        try {
          arr = extractJsonArray(rawReply);
        } catch (parseErr) {
          return jsonRes(
            { ok: false, error: "AI 返回内容无法解析为课表 JSON，建议换更清晰截图或使用粘贴 JSON 兜底", raw: rawReply.slice(0, 600) },
            422
          );
        }

        const courses = arr.map(normalizeParsedCourse).filter(Boolean);
        return jsonRes({ ok: true, model: usedModel, courses });
      } catch (err) {
        return jsonRes({ ok: false, error: "识别失败：" + (err.message || "未知错误") }, 500);
      }
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response("Assets binding missing", { status: 500 });
  }
};
