import pino from 'pino';

function usePrettyLogs() {
  const flag = process.env.LOG_PRETTY?.toLowerCase();
  if (flag === 'true' || flag === '1') return true;
  if (flag === 'false' || flag === '0') return false;
  return process.env.NODE_ENV === 'development';
}

const pretty = usePrettyLogs();

export const logger = pino({
  level: process.env.LOG_LEVEL ?? 'info',
  ...(pretty
    ? {
        transport: {
          target: 'pino-pretty',
          options: {
            colorize: true,
            translateTime: 'SYS:standard',
            ignore: 'pid,hostname',
            singleLine: false,
            messageFormat:
              '{if package}[{package}]{end}{if step} step {step}{end} | {msg}',
          },
        },
      }
    : {
        timestamp: pino.stdTimeFunctions.isoTime,
      }),
});

export function childLogger(bindings = {}) {
  return logger.child(bindings);
}

export function logAxiosError(log, err, context = {}) {
  if (err.response) {
    log.error(
      {
        ...context,
        status: err.response.status,
        data: err.response.data,
      },
      err.message
    );
  } else {
    log.error({ ...context, err: err.message }, 'Request failed');
  }
}
