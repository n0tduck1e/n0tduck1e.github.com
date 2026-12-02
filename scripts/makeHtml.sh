#!/bin/bash
# Build one post: markdown/post.md -> html/post.html
# Usage: scripts/makeHtml.sh <post>   (name without extension)

cd "$(dirname "$0")/.." || exit 1

post="$1"
title=$(grep -m1 '^# ' "markdown/$post.md" | sed 's/^# *//')
[ -n "$title" ] || title="$post"

pandoc -o "html/$post.body.html" "markdown/$post.md"

{
cat <<EOF
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="quackland - malware research, reverse engineering, and CTF writeups">
<meta name="author" content="n0tduck1e">
<link rel="alternate" type="application/rss+xml" title="quackland" href="../feed.xml">
<link rel="stylesheet" href="../style.css">
<link rel="stylesheet" href="../styles/dracula.css">
<script src="../js/highlight.pack.js"></script>
<script>hljs.highlightAll();</script>
<title>$title</title>
</head>
<body>
EOF
cat "html/$post.body.html"
printf '</body>\n</html>\n'
} > "html/$post.html"

rm "html/$post.body.html"
