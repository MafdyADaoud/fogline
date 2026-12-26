# Your bus factor is lying to you

Ask Git who knows your payment module and it will give you a name. It may be the name of someone who pressed "accept".

The bus factor is the number of people a project can lose before it stalls. It is usually [worked out from who wrote the code](https://homepages.dcc.ufmg.br/~mtov/pub/2016-icpc.pdf). That was a fair shortcut while people wrote it. Now that agents write so much of it, the number can look healthy while nobody on the team can explain the module.

## The number was already low

In 2016, researchers estimated the bus factor (they call it the truck factor) of [133 popular GitHub projects](https://arxiv.org/abs/1604.06766v1). In 65% of them it was two or less. When they asked developers from 67 of the projects, most who answered agreed with the list of main authors.

[Their method](https://homepages.dcc.ufmg.br/~mtov/pub/2016-icpc.pdf) looks at who created each file, who changed it, and how much others changed it since. It then removes the top authors one at a time until fewer than half of the files still have an author. Every input comes from commit history.

That worked because writing code by hand leaves something behind. In a [study of 60 open-source developers](https://jacobkrueger.github.io/assets/papers/Krueger2018Remember.pdf), the more often people had edited a file, the better they said they knew it. Even then the knowledge did not last: the median developer said they had forgotten half of a file after 30 days.

So authorship was a proxy with an expiry date. AI has changed what it is a proxy for.

## Who wrote it is no longer who thought about it

Sonar surveyed [1,026 developers and engineering managers](https://www.sonarsource.com/blog/state-of-code-developer-survey-report-2027/) for its latest State of Code report. Those who write code said AI generated or significantly assisted 65% of what they commit, up from 42% a year earlier. Across everyone surveyed, the share who completely agree that they always check AI code before committing it fell from 48% to 39%. These are people describing their own habits, so treat the numbers as a direction, not a measurement.

A commit made this way still carries a person's name. A tool that counts authors still counts that person as someone who knows the code.

There is evidence that they may not. In a [randomised trial by Anthropic](https://www.anthropic.com/research/AI-assistance-coding-skills), 52 mostly junior engineers learned an unfamiliar Python library, half of them with an AI assistant. On a quiz soon afterwards, the AI group averaged 50% and the group coding by hand averaged 67%. The AI group was not significantly faster either.

The more useful finding is inside the AI group. People who leaned on the assistant to write or debug the code for them averaged below 40%. People who asked for explanations, or worked to understand the code after generating it, averaged 65% or more. The trial was small and does not prove that the habit caused the score, but it matches what many of us would expect. Using AI is not the problem. Skipping the understanding is.

Addy Osmani calls the result [comprehension debt](https://addyosmani.com/blog/comprehension-debt/): the growing gap between how much code exists and how much of it any person understands. He points out that velocity and test coverage do not show it.

## Review will not save the number

The usual answer is that somebody reviewed the code. Review can spread knowledge. A [study at Microsoft](https://web.eecs.umich.edu/~weimerw/2018-481/readings/codereview.pdf) found that knowledge transfer and team awareness are among its real benefits, and that understanding the change is the key part of the job. The benefit comes from the understanding, not from the approval.

Look at how much review leaves a trace. A [2026 study of 33,596 pull requests written by agents](https://arxiv.org/pdf/2605.02273) in popular GitHub repositories found that 61% had no recorded review activity. This is not only an AI problem: where the authors compared agent and human pull requests in the same repositories, the human ones were reviewed slightly less often. Some maintainers also read a change without writing anything. Still, if review is where understanding is supposed to come from, much of it leaves nothing we can count.

## Measure understanding instead

Brett Wheeler makes the strongest form of this argument in a [2026 position paper](https://arxiv.org/pdf/2606.20882): once AI writes the code, no reweighting of authorship data can recover who understands it. The paper offers an argument and not new data, but I think it is right about the direction.

A better question than "who wrote this?" is "who has shown that they understand this, and how recently?" Someone can show it by explaining a change in their own words, giving a review with substance, or fixing the module during an incident. The evidence should fade with time, and fade faster when other people rewrite the code.

That is the idea behind [Fogline](https://github.com/fogline-dev/fogline), the open-source tool I am building. It gives each person a score from 0 to 1 for each module, and counts them as understanding it from 0.60. Here is what `fogline demo` prints with the default settings:

| What someone did | Score | Understands it? |
| --- | --- | --- |
| Approved 10 AI-written pull requests, no comments | 0.21 | No |
| Accepted 5 agent sessions into the module | 0.30 | No |
| Wrote it by hand a year ago, 70% rewritten since | 0.03 | No |
| Gave 2 substantive reviews and 1 explanation | 0.65 | Yes |

A scan of Fogline's own repository on 24 December 2026, [at this commit](https://github.com/fogline-dev/fogline/tree/e6f0102), is not flattering. At least 58.5% of the lines added came from AI agents. Three modules are marked critical, and none of them has two people who understand it. I am not writing this from a safe distance.

## What this does not solve

The [weights in the model](https://github.com/fogline-dev/fogline/blob/main/crates/fogline-core/src/signal.rs) are my judgement. They have not been tested against real outcomes, such as who can fix an incident fastest. Fogline also does not read review comments yet. Today it uses git history, self-checks, agent teach-backs, recorded decisions and incident fixes.

Any measure of understanding can also be gamed, and Wheeler's paper warns about this too. It gets worse if the score is used to judge people. This is why Fogline keeps [individual scores private by default](https://github.com/fogline-dev/fogline#-privacy-promise) and shows nobody's score to others without that person's consent. The question for a team is which modules nobody understands, not which developer has the lowest score.

## Try this without any tool

1. List the five modules that would hurt most if they broke tonight.
2. For each one, ask who could explain how it fails, without opening the code or asking an agent. Do not look at Git first.
3. Compare the answers with `git shortlog -sn -- path/to/module`.
4. Where the two lists differ, ask one person to explain the module to another this week.

If the lists match, your bus factor is telling you the truth. If they do not, you now know which number to fix.
