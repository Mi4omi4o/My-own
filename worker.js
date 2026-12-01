export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 防止直接访问后端源码或配置文件
    if (
      url.pathname === '/worker.js' ||
      url.pathname === '/wrangler.toml' ||
      url.pathname === '/wrangler.jsonc'
    ) {
      return new Response('Not Found', { status: 404 });
    }

    // 多设备令牌数据同步接口
    if (url.pathname === '/api/sync') {
      const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      };

      if (!env.OWN_KV) {
        return new Response(
          JSON.stringify({ ok: false, error: '尚未绑定 OWN_KV 存储空间，请检查 wrangler.toml 配置' }),
          { status: 500, headers }
        );
      }

      const auth = request.headers.get('Authorization') || '';
      const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
      if (!token || token.length < 8 || token.length > 128) {
        return new Response(
          JSON.stringify({ ok: false, error: '令牌无效（长度需为 8~128 位）' }),
          { status: 401, headers }
        );
      }

      // 对令牌做 SHA-256 单向哈希作为存储 Key，不同用户严格隔离、互不互通
      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode('own_private_space_v1:' + token)
      );
      const hashHex = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
      const kvKey = 'space_' + hashHex;

      if (request.method === 'GET') {
        const raw = await env.OWN_KV.get(kvKey);
        if (!raw) {
          return new Response(
            JSON.stringify({ ok: true, exists: false, data: null }),
            { headers }
          );
        }
        return new Response(
          JSON.stringify({ ok: true, exists: true, data: JSON.parse(raw) }),
          { headers }
        );
      }

      if (request.method === 'POST') {
        try {
          const body = await request.json();
          if (!body || typeof body !== 'object' || !body.data || typeof body.data !== 'object') {
            return new Response(
              JSON.stringify({ ok: false, error: '提交数据格式无效' }),
              { status: 400, headers }
            );
          }
          const payload = {
            items: Array.isArray(body.data.items) ? body.data.items : [],
            clothes: Array.isArray(body.data.clothes) ? body.data.clothes : [],
            outfits: Array.isArray(body.data.outfits) ? body.data.outfits : [],
            categories:
              body.data.categories && typeof body.data.categories === 'object'
                ? body.data.categories
                : null,
            locations:
              body.data.locations && typeof body.data.locations === 'object'
                ? body.data.locations
                : null,
            updatedAt: Number(body.data.updatedAt) || Date.now()
          };
          await env.OWN_KV.put(kvKey, JSON.stringify(payload));
          return new Response(
            JSON.stringify({ ok: true, updatedAt: payload.updatedAt }),
            { headers }
          );
        } catch (err) {
          return new Response(
            JSON.stringify({ ok: false, error: '保存失败：' + (err.message || '未知错误') }),
            { status: 500, headers }
          );
        }
      }

      return new Response(
        JSON.stringify({ ok: false, error: '不支持的请求方法' }),
        { status: 405, headers }
      );
    }

    // 返回静态网页
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return new Response('Assets binding missing', { status: 500 });
  }
};
