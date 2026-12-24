# Landing page

One static page with a waitlist form. No scripts, no fonts or images from other sites, no analytics.

## Preview

```bash
WAITLIST_FORM_ACTION=https://example.com/ node site/build.mjs /tmp/fogline-site
node --test site/build.test.mjs
```

Then open `/tmp/fogline-site/index.html`.

## Go live

`.github/workflows/site.yml` tests the page on every pull request that changes it. It deploys from `main` to GitHub Pages only once the form has somewhere to send addresses:

1. In **Settings > Pages**, set the source to **GitHub Actions**.
2. Create a list with an email provider that accepts a plain HTML form with an `email` field. For [Buttondown](https://docs.buttondown.com/building-your-subscriber-base) the address is `https://buttondown.com/api/emails/embed-subscribe/<username>`.
3. In **Settings > Secrets and variables > Actions > Variables**, add `WAITLIST_FORM_ACTION` with that address.
4. Run the **Site** workflow, or merge a change to `site/`.

To take the page down, unpublish it in **Settings > Pages** and delete the variable.

## Update the image

`map.png` is the top of `fogline map . --months 0` on this repository, 1120 pixels wide at double resolution. If you replace it, update the numbers and date in the caption and the `alt` text too.
