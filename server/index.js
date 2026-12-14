import config from './lib/config.js';
import { app } from './app.js';
import { log } from './lib/log.js';

app.listen(config.port, () => log.info(`AI Security Scanner Agent listening on http://localhost:${config.port}`));
