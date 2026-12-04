(() => {
	"use strict";

	const WORD_LIST_URL = "passphrase_words.txt";
	const EXPECTED_WORD_COUNT = 7776;
	const WORD_LINE = /^[1-6]{5}\s+([a-z]+(?:-[a-z]+)*)\s*$/;
	const COMMON_WEAK_WORDS = new Set([
		"admin", "administrator", "birthday", "changeme", "dragon", "football",
		"iloveyou", "letmein", "login", "password", "princess", "qwerty",
		"secret", "welcome",
	]);
	const COMMON_PASSPHRASES = [
		["correct", "horse", "battery", "staple"],
		["i", "love", "you"],
		["let", "me", "in"],
		["one", "two", "three", "four"],
		["the", "quick", "brown", "fox"],
		["to", "be", "or", "not", "to", "be"],
	];
	let wordListPromise;

	function tokenizePhrase(value) {
		return String(value || "")
			.normalize("NFKC")
			.toLowerCase()
			.match(/[\p{L}]+(?:['-][\p{L}]+)*/gu) || [];
	}

	function getSecureRandomInteger(maximum) {
		if (!Number.isSafeInteger(maximum) || maximum < 1) {
			throw new Error("The passphrase generator received an invalid word-list size.");
		}
		if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
			throw new Error("Secure random number generation is unavailable in this browser.");
		}

		const range = 2 ** 32;
		const limit = range - (range % maximum);
		const randomValue = new Uint32Array(1);
		do {
			globalThis.crypto.getRandomValues(randomValue);
		} while (randomValue[0] >= limit);
		return randomValue[0] % maximum;
	}

	function shuffleSecurely(items) {
		for (let index = items.length - 1; index > 0; index -= 1) {
			const swapIndex = getSecureRandomInteger(index + 1);
			[items[index], items[swapIndex]] = [items[swapIndex], items[index]];
		}
		return items;
	}

	function parseWordList(text) {
		const words = [];
		for (const line of text.split(/\r?\n/)) {
			if (!line || line.startsWith("#")) {
				continue;
			}
			const match = line.match(WORD_LINE);
			if (!match) {
				throw new Error("The local passphrase word list has an invalid format.");
			}
			words.push(match[1]);
		}

		if (words.length !== EXPECTED_WORD_COUNT || new Set(words).size !== EXPECTED_WORD_COUNT) {
			throw new Error("The local passphrase word list is incomplete.");
		}
		return Object.freeze(words);
	}

	async function loadWordList() {
		if (!wordListPromise) {
			wordListPromise = fetch(WORD_LIST_URL, { cache: "force-cache" })
				.then(response => {
					if (!response.ok) {
						throw new Error("The local passphrase word list could not be loaded.");
					}
					return response.text();
				})
				.then(parseWordList)
				.catch(() => {
					wordListPromise = undefined;
					throw new Error("The local passphrase word list could not be loaded.");
				});
		}
		return wordListPromise;
	}

	function getIdealizedEntropy(wordCount, wordListSize = EXPECTED_WORD_COUNT) {
		return wordCount * Math.log2(wordListSize);
	}

	function selectReplacementIndexes(wordCount) {
		if (wordCount < 2) {
			return [];
		}
		const indexes = Array.from({ length: wordCount }, (_, index) => index);
		const replacementCount = Math.max(1, Math.floor(wordCount / 2));
		return shuffleSecurely(indexes).slice(0, replacementCount);
	}

	function selectRandomWord(words, excludedWord = "") {
		let selectedWord;
		do {
			selectedWord = words[getSecureRandomInteger(words.length)];
		} while (selectedWord === excludedWord && words.length > 1);
		return selectedWord;
	}

	async function generatePassphrase(wordCount, separator, sourcePhrase = "") {
		if (!Number.isInteger(wordCount) || wordCount < 1) {
			throw new Error("Choose at least one word for the passphrase.");
		}
		if (separator !== " " && separator !== "-") {
			throw new Error("Choose a supported passphrase separator.");
		}

		const words = await loadWordList();
		const sourceTokens = tokenizePhrase(sourcePhrase);
		const sourceWords = sourceTokens.slice(0, wordCount);
		const replacementIndexes = selectReplacementIndexes(sourceWords.length);
		const outputWords = [...sourceWords];

		for (const index of replacementIndexes) {
			outputWords[index] = selectRandomWord(words, sourceWords[index]);
		}

		while (outputWords.length < wordCount) {
			outputWords.push(selectRandomWord(words));
		}

		return {
			value: outputWords.join(separator),
			words: outputWords,
			wordCount,
			wordListSize: words.length,
			idealizedEntropy: getIdealizedEntropy(wordCount, words.length),
			sourceTokenCount: sourceTokens.length,
			usedSourceTokenCount: sourceWords.length,
			transformedTokenCount: replacementIndexes.length,
			replacedWordCount: replacementIndexes.length,
			retainedWordCount: sourceWords.length - replacementIndexes.length,
			supplementedWordCount: Math.max(0, wordCount - sourceWords.length),
		};
	}

	function includesSequence(tokens, sequence) {
		if (sequence.length > tokens.length) {
			return false;
		}
		for (let start = 0; start <= tokens.length - sequence.length; start += 1) {
			if (sequence.every((word, index) => tokens[start + index] === word)) {
				return true;
			}
		}
		return false;
	}

	function analyzePassphrase(value) {
		const tokens = tokenizePhrase(value);
		const tokenCounts = new Map();
		for (const token of tokens) {
			tokenCounts.set(token, (tokenCounts.get(token) || 0) + 1);
		}
		const repeatedWords = [...tokenCounts]
			.filter(([, count]) => count > 1)
			.map(([word]) => word);
		const weakWords = [...new Set(tokens.filter(word => COMMON_WEAK_WORDS.has(word)))];
		const commonSequences = COMMON_PASSPHRASES
			.filter(sequence => includesSequence(tokens, sequence))
			.map(sequence => sequence.join(" "));
		const adjacentRepeat = tokens.some((word, index) => index > 0 && word === tokens[index - 1]);
		const shortWords = tokens.filter(word => word.replace(/-/g, "").length < 3);

		let score = 0;
		if (tokens.length >= 2) score = 2;
		if (tokens.length >= 3) score = 4;
		if (tokens.length >= 4) score = 6;
		if (tokens.length >= 5) score = 7;
		if (tokens.length >= 6) score = 8;
		if (tokens.length >= 3 && !repeatedWords.length) score += 1;
		if (tokens.length >= 3 && !commonSequences.length && !weakWords.length) score += 1;
		if (adjacentRepeat || commonSequences.length || weakWords.length) score -= 2;
		if (tokens.length > 1 && shortWords.length === tokens.length) score -= 1;
		if (tokens.length > 1 && tokenCounts.size === 1) {
			score = Math.min(score, 2);
		} else if (repeatedWords.length) {
			score = Math.min(score, 6);
		}
		if (commonSequences.length) {
			score = Math.min(score, 3);
		}
		// Random selection cannot be established from entered text, so this is never a perfect strength score.
		score = Math.max(0, Math.min(8, score));

		return {
			tokens,
			wordCount: tokens.length,
			uniqueWordCount: tokenCounts.size,
			repeatedWords,
			weakWords,
			commonSequences,
			adjacentRepeat,
			shortWords,
			score,
		};
	}

	window.PassphraseTools = Object.freeze({
		analyzePassphrase,
		generatePassphrase,
		getSecureRandomInteger,
		getIdealizedEntropy,
		loadWordList,
		tokenizePhrase,
		wordListSize: EXPECTED_WORD_COUNT,
	});
})();