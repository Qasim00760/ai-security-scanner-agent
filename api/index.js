// Vercel serverless entry: every /api request is handled by the Express app.
// The app is loaded on the first request so that a start-up problem (for example a
// mistyped environment variable) comes back as a readable error instead of a crash.
let appPromise = null;

export default async function handler(req, res) {
  appPromise ||= import('../server/app.js').then((m) => m.app);
  try {
    const app = await appPromise;
    return app(req, res);
  } catch (err) {
    appPromise = null;
    console.error(err);
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: `The server could not start: ${err.message}` }));
  }
}
