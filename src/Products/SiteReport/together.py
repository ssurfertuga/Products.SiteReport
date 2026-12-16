"""Steps of one report at the same time, each in a thread of its own.

The steps wait for another server nearly all the time, so threads are enough. They are daemon threads: a running report never
holds up the end of the Zope process, which concurrent.futures would do.
"""

import threading

AT_ONCE = 4                  # steps of one report, and so connections to the checked site, at the same time


class Step:
	"""One started step."""

	def __init__(self, slots, work, args, options):
		self._slots, self._work, self._args, self._options = slots, work, args, options
		self._value = self._error = None
		self._thread = threading.Thread(target=self._run, name="SiteReport step", daemon=True)
		self._thread.start()

	def _run(self):
		with self._slots:
			try:
				self._value = self._work(*self._args, **self._options)
			except BaseException as exc:          # handed to whoever asks for the result
				self._error = exc

	def wait(self):
		self._thread.join()

	def result(self):
		"""What the step returned, or the error it ended with."""
		self.wait()
		if self._error is not None:
			raise self._error
		return self._value


class Together:
	"""Starts steps; at the end of the with block all of them have ended.

	A step may start others but must not wait for them: it would keep its slot meanwhile.
	"""

	def __init__(self, at_once=AT_ONCE):
		self._slots = threading.BoundedSemaphore(at_once)
		self._steps = []

	def start(self, work, *args, **options):
		step = Step(self._slots, work, args, options)
		self._steps.append(step)
		return step

	def __enter__(self):
		return self

	def __exit__(self, *_error):
		for step in self._steps:          # also sees steps that a step adds while this waits
			step.wait()
