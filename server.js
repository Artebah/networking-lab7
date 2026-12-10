import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 8080);
createApp().listen(port, process.env.HOST ?? '127.0.0.1', () => {
  console.log(`Lab 7 HTTP server listening on port ${port}`);
});
