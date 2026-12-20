# Contributing

Thanks for helping! You need Git and Python 3.10 or newer, and nothing else.

## Making a change

1. Click **Fork** at the top of the [project page](https://github.com/trevonakesh/phishTell).
2. Download your fork and create a branch:

   ```
   git clone https://github.com/YOUR-USERNAME/phishTell.git
   cd phishTell
   git checkout -b my-change
   ```

3. Make the change, then run the tests:

   ```
   python -m unittest discover -s tests
   ```

4. Save it and send it to your fork:

   ```
   git add .
   git commit -m "Say what you changed"
   git push -u origin my-change
   ```

5. Open your fork on GitHub and click **Compare & pull request**.

For anything large, open an issue first so we can agree on the approach. By contributing,
you agree that your work is shared under the project's [MIT license](LICENSE).

## Easy first contributions

- **Add a brand.** Add a line to `BRANDS` in `phishtell/data.py` with every domain the
  company really uses. Set `common_word=True` if the name is also an everyday word.
- **Report a false alarm or a miss.** Open an issue with the link and the output. Write
  dangerous links as `hxxps://bad[.]example` so nobody clicks them by accident.

## Adding a check

1. Write a function in `phishtell/checks.py` that takes a `Link` and yields `Finding`s.
2. Add it to `CHECKS` at the bottom of that file.
3. Test one link it should catch **and** ordinary links it should leave alone.

## Ground rules

- Checks never open the link or use the network.
- Explanations are in plain English, for someone who is not a security expert.
- The tool never says a link is safe, only that it found no warning signs.
- False alarms matter as much as misses.

## Scoring

Points add up, to a maximum of 100. 1 to 24 is low, 25 to 49 is medium, 50 and up is high.
A check should give 50 points only if the sign is strong enough to act on by itself.
