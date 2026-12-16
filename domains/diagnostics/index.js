// domains/diagnostics/index.js — pure L0/L2 deliverability scoring and DNS patch generation territory
const { ActionSpec, denied } = require('#frame/action-spec');
const { evaluateProbeBundle } = require('./scorer');

class Diagnostics {
  constructor() {
    this.openFlag = false;
  }

  open() {
    this.openFlag = true;
    return this;
  }

  close() {
    this.openFlag = false;
    return Promise.resolve();
  }

  actions() {
    return [
      new ActionSpec({
        name: 'Diagnostics.evaluateReport',
        kind: 'command',
        title: 'Evaluate probes and generate DNS patches',
        permission: 'diagnostics.evaluate',
        internal: true,
        input: {
          domain: { required: true, maxLength: 253, label: 'Domain' },
          payloadJson: { required: true, maxLength: 250000, label: 'Probe JSON' },
        },
        output: ['ReportEvaluated', 'Denied'],
        run: ({ domain, payloadJson }) => {
          if (!this.openFlag) return denied('diagnostics territory is closed');
          let bundle;
          try {
            bundle = JSON.parse(payloadJson);
          } catch (_) {
            return denied('invalid probe JSON bundle');
          }
          if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
            return denied('expected a probe bundle object');
          }
          const report = evaluateProbeBundle(domain, bundle);
          return { kind: 'ReportEvaluated', report };
        },
      }),
    ];
  }
}

module.exports = { Diagnostics, evaluateProbeBundle };
