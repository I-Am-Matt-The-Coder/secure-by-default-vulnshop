# Chapter 9 samples

- `gadget-cart.sh`: builds a saved cart whose metadata names `VulnShop.Features.Admin.ExportOptions`, sends it to `/vulnerable/ch09/cart/restore`, and shows the folder its setter created.
- `send-webhook.sh`: signs a payment event with HMAC-SHA256 the way `/api/webhooks/payments` expects. Pass a wrong secret or an age of 600 seconds to see the fixed endpoint refuse it.
- The pipeline samples are in `../ch09-pipeline/` (vulnerable and fixed GitHub Actions workflows, checked by `PipelinePolicy` in the tests).
