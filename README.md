# AWS Assurance Evidence Connectors (sample)

AWS Assurance is an AI-powered governance, risk, and compliance (GRC) service. It gives you always-on audit readiness across regulatory frameworks such as SOC 2, PCI DSS, NIST SP 800-53, and FedRAMP, and across your own custom frameworks. For document evidence, it natively connects to GitHub, SharePoint, and Amazon S3 (see [AWS Assurance evidence connections](https://docs.aws.amazon.com/assurance/latest/userguide/third-party-connections.html)).

This sample extends that set with connectors for more tools your GRC and compliance teams already use. It collects evidence from those tools and sends it to AWS Assurance, which links each item to the controls it is relevant to. You run it in your own AWS account. It reads from your source tools only, and every connector credential is held in AWS Secrets Manager.

You choose what to collect in either of two ways, or both:

- **Source links**: you give the solution a list of links at deploy time, and it collects them on each scheduled run.
- **Control comments**: a teammate pastes a link into a comment on an Assurance control, and the solution collects that link and attaches the evidence to that control. This mode is off until you turn it on at deploy time.

## Connectors

| Connector | Collects |
|---|---|
| Confluence | Pages and their child pages |
| Jira | Issues |
| Google Drive | Docs, Sheets, Slides, files, and folders |
| HCP Terraform | Workspace and organization settings, policy results, and run history |

## What is in this repository

| Folder | Contents |
|---|---|
| `library/` | The Python package that collects evidence and uploads it. Start here to see how the connectors work. |
| `cloudformation/` | Deploy with AWS CloudFormation. |
| `terraform/` | Deploy with Terraform: apply the included configuration as-is, or call the module from your own Terraform. |
| `CONNECTOR-SETUP.md` | The credentials and permissions each connector needs. |

## Architecture

![Evidence import architecture](docs/architecture.png)

## Get started

1. Create the credentials for the connectors you want, following `CONNECTOR-SETUP.md`.
2. Choose a deployment and follow its Quickstart:
   - CloudFormation: `cloudformation/README.md`
   - Terraform: `terraform/README.md`

The Quickstart builds the package, deploys the stack, and then stores each connector token in the secret the deployment creates. The secrets do not exist until the deployment creates them, so you store the tokens after you deploy, not before. Both deployments build the package from `library/` in this repository, so clone the whole repository before you deploy.

## Security

The solution reads from your source tools and writes evidence to AWS Assurance. It does not change your source tools. Connector credentials are read from AWS Secrets Manager and are never written to code or deployment state.

## Sample code

This is sample code for non-production use. Work with your security and legal teams to meet your organization's security, regulatory, and compliance requirements before you deploy it.

## License

This project is licensed under the MIT-0 License. See `LICENSE`.
